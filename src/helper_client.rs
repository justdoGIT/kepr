//! Shared client for exact credential-helper reads and conditional writes.
use crate::client::send_request;
use kepr_core::generate::ZeroString;
use kepr_core::protocol::{Request, Response};
use kepr_core::protocol_store::{StoreRequest, StoreResponse};

pub(crate) const UNAVAILABLE: &str = "credential unavailable";

pub(crate) fn lookup(name: &str) -> Result<Option<ZeroString>, &'static str> {
    let request = Request::Store(StoreRequest::HelperLookup { name: name.into() });
    match send_request(&request) {
        Ok(Response::GetOk { name: got, value }) if got == name => Ok(Some(value)),
        Ok(Response::Store(StoreResponse::HelperMissing)) => Ok(None),
        _ => Err(UNAVAILABLE),
    }
}

pub(crate) fn change(request: StoreRequest) -> Result<(), &'static str> {
    let erase = matches!(request, StoreRequest::HelperErase { .. });
    match (erase, send_request(&Request::Store(request))) {
        (false, Ok(Response::SetOk { .. })) | (true, Ok(Response::DeleteOk { .. })) => Ok(()),
        (true, _) => Err("could not erase login"),
        (false, _) => Err("could not store login"),
    }
}
