//! Retcon's part inside a machine, as a Virtax guest service. `retcon` gives it
//! to a machine for its repair, and takes it away again.
//!
//! The memory it leaves behind has the old key: its question, and pages of the
//! files it read. So the machine's memory is rewritten after it is done.

mod files;

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context;
use retcon_core::wire;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

mod proto {
    pub mod init {
        tonic::include_proto!("virtax.init");
    }
    pub mod files {
        tonic::include_proto!("retcon.guest");
    }
}
use proto::files::{Json, files_server};
use proto::init::{ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest, guest_server};

#[derive(Clone, Default)]
struct Service {
    moments: Arc<Mutex<Vec<String>>>,
}

#[tonic::async_trait]
impl guest_server::Guest for Service {
    async fn configure(
        &self,
        _: Request<ConfigureRequest>,
    ) -> Result<Response<ConfigureAnswer>, Status> {
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(&self, request: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
        let moment = request.into_inner().moment();
        if moment == Hook::BeforeCapture {
            // The point's disks then have what its memory only would.
            // Safety: it takes nothing and cannot fail.
            unsafe { libc::sync() };
        }
        let name = moment
            .as_str_name()
            .trim_start_matches("HOOK_")
            .to_lowercase();
        self.moments
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name);
        Ok(Response::new(HookAnswer { done: true }))
    }
}

#[tonic::async_trait]
impl files_server::Files for Service {
    async fn fix(&self, request: Request<Json>) -> Result<Response<Json>, Status> {
        let asked = retcon_core::Zeroizing::new(request.into_inner().json);
        // Its error could quote a key.
        let files: wire::Files = serde_json::from_slice(&asked)
            .map_err(|_| Status::invalid_argument("the question cannot be read"))?;
        let mut fixed =
            tokio::task::spawn_blocking(move || files::fix(Path::new("/"), &files.old, &files.new))
                .await
                .map_err(|error| Status::internal(error.to_string()))?;
        fixed
            .moments
            .clone_from(&self.moments.lock().unwrap_or_else(PoisonError::into_inner));
        let json =
            serde_json::to_vec(&fixed).map_err(|error| Status::internal(error.to_string()))?;
        Ok(Response::new(Json { json }))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let socket = std::env::args()
        .skip(1)
        .last()
        .context("init gives the socket as the last argument")?;
    match std::fs::remove_file(&socket) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let listener = UnixListener::bind(&socket)?;
    let service = Service::default();
    tonic::transport::Server::builder()
        .add_service(guest_server::GuestServer::new(service.clone()))
        .add_service(files_server::FilesServer::new(service))
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await?;
    Ok(())
}
