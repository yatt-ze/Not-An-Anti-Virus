//! Update channels and the decision of what a run does (§8, §13).

use crate::lifecycle::RecordedChannel;

use super::version::Version;

/// A channel a run can follow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Channel {
    Stable,
    Nightly,
}

impl Channel {
    /// The name `NAV_CHANNEL` and the JSON use.
    pub(super) fn name(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Nightly => "nightly",
        }
    }

    /// The `navctl update` option that selects it.
    pub(super) fn flag(self) -> &'static str {
        match self {
            Channel::Stable => "--stable",
            Channel::Nightly => "--nightly",
        }
    }

    /// How output refers to it.
    pub(super) fn label(self) -> &'static str {
        match self {
            Channel::Stable => "stable releases",
            Channel::Nightly => "the nightly channel",
        }
    }

    /// The receipt's `channel` value; stable is written as no field.
    pub(super) fn recorded(self) -> Option<&'static str> {
        (self == Channel::Nightly).then_some("nightly")
    }
}

/// What a run does, given the offered version.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Action {
    /// Install the offered version.
    Update,
    /// Nothing newer, but the recorded channel changes: rewrite the receipt only.
    Switch,
    /// Nothing newer and nothing to record.
    Keep,
}

/// Decides the run from the running version, the offered one, the receipt's
/// channel and the explicit flag. An unknown recorded channel counts as
/// changing under any flag.
pub(super) fn decide(
    cur: &Version,
    offered: &Version,
    recorded: RecordedChannel,
    flag: Option<Channel>,
) -> Action {
    if offered > cur {
        return Action::Update;
    }
    let changes = flag.is_some_and(|c| match recorded {
        RecordedChannel::Stable => c != Channel::Stable,
        RecordedChannel::Nightly => c != Channel::Nightly,
        RecordedChannel::Unknown => true,
    });
    if changes {
        Action::Switch
    } else {
        Action::Keep
    }
}
