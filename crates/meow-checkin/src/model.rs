//! What the engine stores and what goes over the API.
//!
//! The stored types hold no variable value: values live in
//! [`crate::store::Secrets`], in a file of their own, and are joined in
//! only when a task is shown ([`TaskView`]) or run.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How a task's requests leave: straight out, or through the core's rules
/// and lines like any other connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Direct,
    Proxy,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
        }
    }
}

fn yes() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One site's daily check-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub name: String,
    pub home: String,
    #[serde(default)]
    pub access: Access,
    /// The proxy or group every request of the task goes out through,
    /// whatever the rules say. `None`: the rules decide. Only read while
    /// `access` is [`Access::Proxy`] ([`Task::policy`]).
    #[serde(default, rename = "policy")]
    pub proxy_policy: Option<String>,
    /// Local time of the daily run, minutes after midnight.
    pub minute_of_day: u16,
    /// Optional end of the day's random window: the run happens at a
    /// minute in `minute_of_day..=schedule_end_minute`, the same one for
    /// this task and day (a restart does not move it). `None`: exactly
    /// `minute_of_day`.
    #[serde(default)]
    pub schedule_end_minute: Option<u16>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub steps: Vec<Step>,
    #[serde(default)]
    pub variables: Vec<VariableDef>,
}

impl Task {
    /// The proxy or group the task's requests are sent through; `None`
    /// for a direct task and for one that follows the rules.
    pub fn policy(&self) -> Option<&str> {
        match self.access {
            Access::Direct => None,
            Access::Proxy => self.proxy_policy.as_deref(),
        }
    }

    pub fn variable(&self, name: &str) -> Option<&VariableDef> {
        self.variables.iter().find(|v| v.name == name)
    }

    /// The minute today's run is due: the fixed minute, or one drawn from
    /// the day's window. The draw depends only on the task and the day, so
    /// the time holds still while the app runs and across restarts.
    pub fn due_minute(&self, day: &str) -> u16 {
        let Some(end) = self.schedule_end_minute else {
            return self.minute_of_day;
        };
        let end = end.max(self.minute_of_day);
        let span = u64::from(end - self.minute_of_day) + 1;
        if span <= 1 {
            return self.minute_of_day;
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.id.as_bytes().iter().chain(day.as_bytes()) {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.minute_of_day + (h % span) as u16
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    Api(ApiStep),
    Click(ClickStep),
}

impl Step {
    pub fn id(&self) -> &str {
        match self {
            Self::Api(s) => &s.id,
            Self::Click(s) => &s.id,
        }
    }

    pub fn set_id(&mut self, id: String) {
        match self {
            Self::Api(s) => s.id = id,
            Self::Click(s) => s.id = id,
        }
    }
}

/// Re-send one request. `url`, header values and a text `body` may refer
/// to the task's variables as `{name}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiStep {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Off: the step stays in the task but the run skips it.
    #[serde(default = "yes", skip_serializing_if = "is_false")]
    pub enabled: bool,
    pub method: String,
    pub url: String,
    /// Lower-case names.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_base64: bool,
    /// The page the request was made from: `Origin` / `Referer` at replay.
    pub page: String,
    #[serde(default)]
    pub recorded_status: Option<u16>,
    #[serde(default)]
    pub recorded_content_type: Option<String>,
}

/// Click an element of a page. The core cannot: it asks the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickStep {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub page: String,
    /// Opaque to the core: stored and handed back in order.
    #[serde(default)]
    pub locators: Vec<Locator>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub tag: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locator {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Auto,
    Manual,
}

/// What the app reads an `auto` variable from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoFrom {
    CookieHeader,
    Cookie,
    LocalStorage,
    ResponseField,
    RequestHeader,
}

impl AutoFrom {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "cookie_header" => Self::CookieHeader,
            "cookie" => Self::Cookie,
            "local_storage" => Self::LocalStorage,
            "response_field" => Self::ResponseField,
            "request_header" => Self::RequestHeader,
            _ => return None,
        })
    }

    /// Read from the cookie jar.
    pub fn is_cookie(self) -> bool {
        matches!(self, Self::CookieHeader | Self::Cookie)
    }

    /// The value belongs to one site (the variable's `url`, else the
    /// task's `home`) and is only ever sent there: cookies, and what the
    /// page put in a header of its requests to that site.
    pub fn is_site_bound(self) -> bool {
        matches!(
            self,
            Self::CookieHeader | Self::Cookie | Self::RequestHeader
        )
    }
}

/// A variable's name and where its value comes from. Never its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableDef {
    pub name: String,
    pub source: Source,
    /// `auto` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<AutoFrom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// A variable as the API shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VariableView {
    pub name: String,
    pub source: Source,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<AutoFrom>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<Option<String>>,
    /// `manual` only; masked unless the caller asked for manual values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// `manual` only: `value` is [`MASK`], not what the user typed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked: Option<bool>,
    pub has_value: bool,
    pub updated_at: Option<String>,
}

/// Stands in for a manual variable's value where it is not revealed.
pub const MASK: &str = "••••••";

/// A task as the API shows it: [`Task`] with [`VariableView`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskView {
    pub id: String,
    pub name: String,
    pub home: String,
    pub access: Access,
    /// As stored: kept while `access` is `direct`, where it is not used.
    pub policy: Option<String>,
    pub minute_of_day: u16,
    pub schedule_end_minute: Option<u16>,
    pub enabled: bool,
    pub subscription_id: Option<String>,
    pub steps: Vec<Step>,
    pub variables: Vec<VariableView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Scheduled,
    CatchUp,
    Manual,
    Trial,
    /// A scheduled run that failed for a reason worth trying again.
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Ok,
    Failed,
    NotFound,
    LoggedOut,
    /// A click step while no app was connected. Not a failure.
    NeedsApp,
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub step_id: String,
    pub status: StepStatus,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub summary: String,
}

impl StepResult {
    pub fn new(step_id: &str, status: StepStatus, summary: impl Into<String>) -> Self {
        Self {
            step_id: step_id.to_string(),
            status,
            http_status: None,
            summary: summary.into(),
        }
    }
}

/// One run of one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub task_id: String,
    /// Local date `yyyy-MM-dd` the run started on.
    pub day: String,
    pub started_at: String,
    /// `None`: running, or interrupted.
    #[serde(default)]
    pub finished_at: Option<String>,
    pub trigger: Trigger,
    #[serde(default)]
    pub steps: Vec<StepResult>,
    /// The whole task could not run.
    #[serde(default)]
    pub error: Option<String>,
}

/// Everything the page shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    pub tasks: Vec<TaskView>,
    pub runs: Vec<Run>,
    pub running_task_id: Option<String>,
    pub queued_task_ids: Vec<String>,
}

/// Core → app: perform these steps in a hidden webview. A `click` step is
/// done on the page; an `api` step is sent by the page's browser (请求中继),
/// with the browser's own login state and TLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClickRequest {
    pub id: String,
    pub task_id: String,
    pub access: Access,
    /// The proxy or group the task's requests use ([`Task::policy`]).
    pub policy: Option<String>,
    pub timeout_ms: u64,
    pub steps: Vec<Step>,
}

/// App → core: what happened for one step of a [`ClickRequest`]. Facts
/// only; the verdict is the core's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickReport {
    #[serde(default)]
    pub request_id: String,
    pub step_id: String,
    #[serde(default)]
    pub found: bool,
    #[serde(default)]
    pub final_url: Option<String>,
    #[serde(default)]
    pub password_field: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// An `api` step sent by the page's browser: the answer's status (0
    /// when the browser did not get one).
    #[serde(default)]
    pub http_status: Option<u16>,
    /// An `api` step: the answer's `Content-Type`.
    #[serde(default)]
    pub content_type: Option<String>,
    /// An `api` step: the answer's body as text, at most 256 KiB.
    #[serde(default)]
    pub body: Option<String>,
    /// The body was longer and was cut.
    #[serde(default)]
    pub truncated: bool,
    /// Values of the task's `response_field` variables the page read from
    /// that answer.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleExport {
    pub text: String,
    pub link: String,
    pub file_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleWarning {
    pub code: &'static str,
    pub message: String,
    pub detail: String,
}

/// What a pasted rule would add, and what the user must be told first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleCheck {
    pub ok: bool,
    pub error: Option<String>,
    pub name: String,
    pub home: String,
    pub steps: Vec<Step>,
    pub variables: Vec<VariableDef>,
    pub warnings: Vec<RuleWarning>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(id: &str, minute: u16, end: Option<u16>) -> Task {
        Task {
            id: id.into(),
            name: id.into(),
            home: "https://x.example/".into(),
            access: Access::Direct,
            proxy_policy: None,
            minute_of_day: minute,
            schedule_end_minute: end,
            enabled: true,
            subscription_id: None,
            steps: vec![],
            variables: vec![],
        }
    }

    #[test]
    fn the_days_due_minute_is_the_apps() {
        // The app draws the same minute to know how long a hidden run
        // stays (proxy_dev_shell/test/checkin_autostart_test.dart).
        assert_eq!(task("main", 510, Some(600)).due_minute("2026-10-12"), 515);
        assert_eq!(
            task("backup", 510, Some(1440)).due_minute("2026-10-12"),
            903
        );
        assert_eq!(task("main", 510, None).due_minute("2026-10-12"), 510);
    }
}
