//! Net parat (fix5): sirf neeche ki parat — url/policy/http/tls/error.
//! Fix5: poori parat `pub(crate)` hai. Pehle `net::http::{build_request,
//! read_response, Conn}` + `TlsConnector::wrap` pub the — bina
//! FetchClient/policy/jar/env ke raw fetch ka dusra raasta khula tha
//! ("shim nahi bacha" daava pub API par pura sach nahi tha). Ab bahar
//! ka ek hi raasta `crate::fetch::FetchClient` hai; config/error type
//! (`Policy`, `Limits`, `NetError`, `ErrorKind`) `crate::fetch` se
//! re-export hote hain taaki caller unhe naam se use kar sake.
pub(crate) mod error;
pub(crate) mod http;
pub(crate) mod policy;
pub(crate) mod tls;
pub(crate) mod url;
