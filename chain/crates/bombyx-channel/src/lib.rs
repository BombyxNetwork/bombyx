pub mod svc;
pub mod transport;

#[cfg(feature = "server")]
pub mod server;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
