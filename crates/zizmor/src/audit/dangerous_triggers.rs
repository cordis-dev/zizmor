use std::sync::LazyLock;

use github_actions_models::common::{Uses, expr::LoE};
use itertools::Itertools as _;

use super::{Audit, AuditLoadError, audit_meta};
use crate::audit::AuditError;
use crate::finding::{Confidence, Finding, Severity};
use crate::models::coordinate::ActionCoordinate;
use crate::models::uses::RepositoryUsesExt as _;
use crate::models::workflow::{Job, Step, Workflow};
use crate::models::{StepBodyCommon, StepCommon as _};
use crate::state::AuditState;

#[allow(clippy::unwrap_used)]
static ACTIONS_LABELER: LazyLock<ActionCoordinate> =
    LazyLock::new(|| ActionCoordinate::NotConfigurable("actions/labeler".parse().unwrap()));

const PULL_REQUEST_FETCHES: &[&str] = &["gh pr checkout", "refs/pull/", "git fetch", "git pull"];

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
    /// reusable workflow, checking out another ref or repository, or fetching it in a script.
    fn may_fetch_pull_request_code(workflow: &Workflow) -> bool {
        workflow.jobs().any(|job| match job {
            Job::ReusableWorkflowCallJob(_) => true,
            Job::NormalJob(job) => job
                .steps()
                .any(|step| Self::step_may_fetch_pull_request_code(&step)),
        })
    }

    fn step_may_fetch_pull_request_code(step: &Step) -> bool {
        match step.body() {
            Some(StepBodyCommon::Run { run, .. }) => {
                PULL_REQUEST_FETCHES.iter().any(|fetch| run.contains(fetch))
            }
            Some(StepBodyCommon::Uses {
                uses: Uses::Repository(uses),
                with,
            }) if uses.matches("actions/checkout") => match with {
                LoE::Literal(with) => with.contains_key("ref") || with.contains_key("repository"),
                LoE::Expr(_) => true,
            },
            _ => false,
        }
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
