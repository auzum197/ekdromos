//! Shared data types across ekdromos.

/// Return type for fns that poll the status of task handles.
pub enum PollReport<T, E> {
    NoHandle,
    NotReady,
    Ready(Result<T, E>),
}
