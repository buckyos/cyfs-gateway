//! A local HTTP service that exposes the exact request handed to it.
//! Move the fields to avoid counting copies made by the fixture.
use super::requests::Request;
use cyfs_gateway_lib::{HttpServer, ServerError, ServerResult, StreamInfo};
use http::{Response, Version};
use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;

pub struct Echo;

#[async_trait::async_trait]
impl HttpServer for Echo {
    async fn serve_request(
        &self,
        req: Request,
        _: StreamInfo,
    ) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
        let (parts, body) = req.into_parts();
        let mut response = Response::new(body);
        *response.headers_mut() = parts.headers;
        *response.extensions_mut() = parts.extensions;
        Ok(response)
    }

    fn id(&self) -> String {
        "echo".into()
    }

    fn http_version(&self) -> Version {
        Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}
