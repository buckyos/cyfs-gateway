// Used only in the disposable copy built by metrics.py. Keep snapshot storage,
// admission, worker deadlines and the typed error paths identical.
impl Counters {
    pub(super) fn begin(&self) -> Caller {
        Caller
    }
}

pub(super) struct Caller;

impl Caller {
    pub(super) fn finish(self, _: &Outcome) {}
}

pub(super) struct Activity;
pub(super) struct Execution;

impl Activity {
    pub(super) fn admitted(_: &Arc<Counters>) -> Self {
        Self
    }
    pub(super) fn enqueue(&mut self) {}
    pub(super) fn start(&mut self) -> Execution {
        Execution
    }
}
