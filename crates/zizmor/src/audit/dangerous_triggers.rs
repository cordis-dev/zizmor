use std::sync::LazyLock;

use github_actions_models::common::Uses;
use itertools::Itertools as _;

use super::{Audit, AuditLoadError, audit_meta};
use crate::audit::AuditError;
use crate::finding::{Confidence, Finding, Severity};
use crate::models::coordinate::{ActionCoordinate, ControlExpr, ControlFieldType, Toggle};
use crate::models::workflow::{Job, Workflow};
use crate::models::{StepBodyCommon, StepCommon as _};
use crate::state::AuditState;

#[allow(clippy::unwrap_used)]
static ACTIONS_LABELER: LazyLock<ActionCoordinate> =
    LazyLock::new(|| ActionCoordinate::NotConfigurable("actions/labeler".parse().unwrap()));

#[allow(clippy::unwrap_used)]
static ACTIONS_CHECKOUT_OTHER_REF: LazyLock<ActionCoordinate> =
    LazyLock::new(|| ActionCoordinate::Configurable {
        uses_pattern: "actions/checkout".parse().unwrap(),
        control: ControlExpr::any([
            ControlExpr::field(Toggle::OptIn, "ref", ControlFieldType::FreeString, false),
            ControlExpr::field(
                Toggle::OptIn,
                "repository",
                ControlFieldType::FreeString,
                false,
            ),
        ]),
    });

const PULL_REQUEST_FETCHES: &[&str] = &["gh pr checkout", "gh pr diff", "gh repo clone", "pull/"];

/// Tests whether a script may fetch pull request code.
fn script_fetches_pull_request(script: &str) -> bool {
    // Join lines continued with a trailing backslash, so that a command split over
    // them is seen whole.
    let script = script.replace("\\\n", " ");
    PULL_REQUEST_FETCHES
        .iter()
        .any(|fetch| script.contains(fetch))
        || script.lines().any(runs_git_fetch)
}

/// Tests whether a line of a script runs `git fetch`, `git pull` or `git clone`, also
/// with options before the subcommand, such as `git -C dir fetch`, or inside a subshell
/// or command substitution.
fn runs_git_fetch(line: &str) -> bool {
    let mut words =
        line.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`'));
    words.by_ref().any(|word| word == "git")
        && words.any(|word| matches!(word, "fetch" | "pull" | "clone"))
}

pub(crate) struct DangerousTriggers;

audit_meta!(
    DangerousTriggers,
    "dangerous-triggers",
    "use of fundamentally insecure workflow trigger"
);

impl DangerousTriggers {
    /// Tests whether the given workflow is (1) a single job, (2) that single job has a single
    /// step, and (3) that single step matches the given action coordinate.
    fn is_single_step_workflow(workflow: &Workflow, coord: &ActionCoordinate) -> bool {
        if let Ok(Job::NormalJob(job)) = workflow.jobs().exactly_one()
            && let Ok(step) = job.steps().exactly_one()
            && coord.usage(&step).is_some()
        {
            true
        } else {
            false
        }
    }

    /// Tests whether any job may bring pull request code onto the runner: by calling a
    /// reusable workflow or a local action, checking out another ref or repository, or
    /// fetching it in a script.
    fn may_fetch_pull_request_code(workflow: &Workflow) -> bool {
        workflow.jobs().any(|job| match job {
            Job::ReusableWorkflowCallJob(_) => true,
            Job::NormalJob(job) => job.steps().any(|step| match step.body() {
                Some(StepBodyCommon::Run { run, .. }) => script_fetches_pull_request(run),
                // We can't see what a local action does, so assume the worst.
                Some(StepBodyCommon::Uses {
                    uses: Uses::Local(_),
                    ..
                }) => true,
                _ => ACTIONS_CHECKOUT_OTHER_REF.usage(&step).is_some(),
            }),
        })
    }
}

#[async_trait::async_trait]
impl Audit for DangerousTriggers {
    fn new(_state: &AuditState) -> Result<Self, AuditLoadError> {
        Ok(Self)
    }

    async fn audit_workflow<'doc>(
        &self,
        workflow: &'doc Workflow,
        _group: &crate::registry::input::InputGroup,
    ) -> Result<Vec<Finding<'doc>>, AuditError> {
        let mut findings = vec![];

        // Bug #2448: we dropped the entire `on:` span when we switched to more
        // precise trigger spans, so users who had an ignore comment elsewhere in
        // the `on:` block stopped getting suppressions.
        let on_location = workflow.location().with_keys(["on".into()]);

        // We don't flag `pull_request_target` if the only step in the workflow
        // is `actions/labeler`, since it's a blessed first-party action and
        // is presumed secure for this trigger.
        if let Some(location) = workflow.pull_request_target()
            && !Self::is_single_step_workflow(workflow, &ACTIONS_LABELER)
        {
            findings.push(
                Self::finding()
                    .confidence(Confidence::Medium)
                    .severity(Severity::High)
                    .add_location(on_location.clone().hidden())
                    .add_location(
                        location
                            .primary()
                            .annotated("pull_request_target is almost always used insecurely"),
                    )
                    .build(workflow)?,
            );
        }

        if let Some(location) = workflow.workflow_run() {
            findings.push(
                Self::finding()
                    .confidence(Confidence::Medium)
                    .severity(Severity::High)
                    .add_location(on_location.clone().hidden())
                    .add_location(
                        location
                            .primary()
                            .annotated("workflow_run is almost always used insecurely"),
                    )
                    .build(workflow)?,
            );
        }

        // `issue_comment` runs only the default branch, so it is dangerous only when the
        // workflow brings in pull request code.
        if let Some(location) = workflow.issue_comment()
            && Self::may_fetch_pull_request_code(workflow)
        {
            findings.push(
                Self::finding()
                    .confidence(Confidence::Medium)
                    .severity(Severity::High)
                    .add_location(on_location.clone().hidden())
                    .add_location(
                        location
                            .primary()
                            .annotated("issue_comment is almost always used insecurely"),
                    )
                    .build(workflow)?,
            );
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::script_fetches_pull_request;

    #[test]
    fn test_script_fetches_pull_request() {
        for script in [
            "gh pr checkout 123",
            "git fetch origin pull/123/head",
            "git -C src fetch \"$URL\" \"$REF\"",
            "(cd src && git fetch \"$URL\" \"$REF\")",
            "sha=$(git fetch \"$URL\" \"$REF\")",
            "git \\\n  fetch \"$URL\" \"$REF\"",
        ] {
            assert!(script_fetches_pull_request(script), "{script}");
        }

        for script in [
            "echo hello",
            "git status",
            "git log --oneline\necho fetch",
            "git rev-parse HEAD",
        ] {
            assert!(!script_fetches_pull_request(script), "{script}");
        }
    }
}
