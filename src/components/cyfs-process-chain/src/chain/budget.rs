use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Per-execution limits, copied when a hook is linked. Standalone hosts opt in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionLimits {
    /// Cumulative PureFunction attempts in one executor fork, across all aliases.
    /// None disables accounting. Some(0) rejects every attempt.
    pub max_function_calls: Option<u32>,
}

/// Blocks and nested chain invocations share one budget. A fresh top-level fork
/// copies only the limits. An unlimited execution needs no allocation or atomic ops.
#[derive(Clone, Default)]
pub struct ExecutionBudget {
    function_calls: Option<Arc<CallBudget>>,
}

struct CallBudget {
    limit: u32,
    remaining: AtomicU32,
}

impl ExecutionBudget {
    pub fn new(limits: ExecutionLimits) -> Self {
        Self {
            function_calls: limits.max_function_calls.map(|limit| {
                Arc::new(CallBudget {
                    limit,
                    remaining: AtomicU32::new(limit),
                })
            }),
        }
    }

    pub fn limits(&self) -> ExecutionLimits {
        ExecutionLimits {
            max_function_calls: self.function_calls.as_ref().map(|calls| calls.limit),
        }
    }

    pub fn remaining_function_calls(&self) -> Option<u32> {
        self.function_calls
            .as_ref()
            .map(|calls| calls.remaining.load(Ordering::Relaxed))
    }

    pub(crate) fn charge_function_call(&self) -> Result<(), String> {
        if let Some(calls) = &self.function_calls {
            calls
                .remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .map_err(|_| format!("pure function call limit ({}) exceeded", calls.limit))?;
        }
        Ok(())
    }
}
