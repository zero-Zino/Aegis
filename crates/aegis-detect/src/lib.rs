//! Rule loading and matching. The only Aegis crate that may depend on `RSigma`,
//! whose types never appear in this crate's public interface.

mod logsource;
mod rules;
mod session;

pub use rules::{CheckResult, RuleError, RuleInfo, RuleSet, SkippedRule};
pub use session::{Correlated, Match, Session, SessionSummary};
