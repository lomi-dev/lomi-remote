//! Authority-free existing-pane layout planning. No Store, journal, operation,
//! capability, callback, PTY spawn/stop or remote admission is provided here.
use lomi_remote_protocol::{PaneId, TabId, rpc::*};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalMoveLayout {
    pub pane_id: PaneId,
    pub source_tab_id: TabId,
    pub target_tab_id: TabId,
    pub target_pane_id: PaneId,
    pub placement: MovePlacement,
    pub axis: SplitAxis,
}
impl From<&TerminalMoveParams> for TerminalMoveLayout {
    fn from(params: &TerminalMoveParams) -> Self {
        Self {
            pane_id: params.pane_id,
            source_tab_id: params.source_tab_id,
            target_tab_id: params.target_tab_id,
            target_pane_id: params.target_pane_id,
            placement: params.placement,
            axis: params.axis.unwrap_or(SplitAxis::Horizontal),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalMoveError {
    InvalidArgument,
    NotFound,
    ResourceExhausted,
}

/// Clone and move exactly one existing pane. Preserve context, revision, names
/// and the entire pane/session tuple. Failure leaves the input unchanged.
/// The caller alone owns any CAS, journal, revision advance or authorization.
pub fn plan_terminal_move(
    state: &WorkspaceState,
    movement: &TerminalMoveLayout,
) -> Result<WorkspaceState, TerminalMoveError> {
    let mut next = state.clone();
    if movement.pane_id == movement.target_pane_id {
        return Err(TerminalMoveError::InvalidArgument);
    }
    let index = next
        .tabs
        .0
        .iter()
        .position(|tab| tab.tab_id == movement.source_tab_id)
        .ok_or(TerminalMoveError::NotFound)?;
    let (layout, moved) = remove_pane(next.tabs.0[index].layout.clone(), movement.pane_id);
    let moved = moved.ok_or(TerminalMoveError::NotFound)?;
    if let Some(layout) = layout {
        next.tabs.0[index].layout = layout;
    } else {
        next.tabs.0.remove(index);
    }
    if movement.placement == MovePlacement::NewTab {
        let name = state.tabs.0[index].name.clone();
        let at = next
            .tabs
            .0
            .iter()
            .position(|tab| tab.tab_id == movement.target_tab_id)
            .ok_or(TerminalMoveError::NotFound)?;
        next.tabs.0.insert(
            at + 1,
            TerminalTab {
                tab_id: TabId::from_bytes(*uuid::Uuid::new_v4().as_bytes())
                    .map_err(|_| TerminalMoveError::InvalidArgument)?,
                name,
                layout: TerminalLayout::Pane { pane: moved },
            },
        );
        if next.tabs.0.len() > 32 || next.validate().is_err() {
            return Err(TerminalMoveError::ResourceExhausted);
        }
        return Ok(next);
    }
    let target = next
        .tabs
        .0
        .iter_mut()
        .find(|tab| tab.tab_id == movement.target_tab_id)
        .ok_or(TerminalMoveError::NotFound)?;
    if !replace_node(&mut target.layout, movement.target_pane_id, &mut |old| {
        let moved = TerminalLayout::Pane {
            pane: moved.clone(),
        };
        let (first, second) = if movement.placement == MovePlacement::Before {
            (moved, old)
        } else {
            (old, moved)
        };
        TerminalLayout::Split {
            axis: movement.axis,
            first: Box::new(first),
            second: Box::new(second),
        }
    }) {
        return Err(TerminalMoveError::NotFound);
    }
    if next.tabs.0.len() > 32 || next.validate().is_err() {
        return Err(TerminalMoveError::ResourceExhausted);
    }
    Ok(next)
}

fn replace_node(
    layout: &mut TerminalLayout,
    id: PaneId,
    replace: &mut impl FnMut(TerminalLayout) -> TerminalLayout,
) -> bool {
    match layout {
        TerminalLayout::Pane { pane } if pane.pane_id == id => {
            *layout = replace(layout.clone());
            true
        }
        TerminalLayout::Split { first, second, .. } => {
            replace_node(first, id, replace) || replace_node(second, id, replace)
        }
        _ => false,
    }
}
fn remove_pane(
    layout: TerminalLayout,
    id: PaneId,
) -> (Option<TerminalLayout>, Option<TerminalPane>) {
    match layout {
        TerminalLayout::Pane { pane } if pane.pane_id == id => (None, Some(pane)),
        TerminalLayout::Split {
            axis,
            first,
            second,
        } => {
            let (first, removed) = remove_pane(*first, id);
            if let Some(removed) = removed {
                return (
                    match first {
                        Some(first) => Some(TerminalLayout::Split {
                            axis,
                            first: Box::new(first),
                            second,
                        }),
                        None => Some(*second),
                    },
                    Some(removed),
                );
            }
            let (second, removed) = remove_pane(*second, id);
            (
                match second {
                    Some(second) => Some(TerminalLayout::Split {
                        axis,
                        first: Box::new(first.expect("no removal in first")),
                        second: Box::new(second),
                    }),
                    None => first,
                },
                removed,
            )
        }
        other => (Some(other), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id<T: TryFrom<String>>(n: u8) -> T
    where
        T::Error: std::fmt::Debug,
    {
        format!("00000000-0000-4000-8000-0000000000{n:02x}")
            .try_into()
            .unwrap()
    }
    fn leaf(n: u8) -> TerminalLayout {
        TerminalLayout::Pane {
            pane: TerminalPane {
                pane_id: id(n),
                session: None,
                state: PaneState::Stopped,
            },
        }
    }
    fn state() -> WorkspaceState {
        let context: lomi_remote_protocol::WorkspaceContext = serde_json::from_value(
            serde_json::json!({
                "workspaceId": "00000000-0000-4000-8000-000000000001",
                "workspaceEpoch": "00000000-0000-4000-8000-000000000002",
                "runtimeId": "00000000-0000-4000-8000-000000000003",
                "runtimeGeneration": "1",
                "hostAccessEpoch": "0",
                "grantRevision": "0"
            }),
        )
        .unwrap();
        let tab = |t: u8, layout| TerminalTab {
            tab_id: id(t),
            name: DisplayText::try_from(format!("Tab {t}")).unwrap(),
            layout,
        };
        WorkspaceState {
            context,
            domain_revision: lomi_remote_protocol::DecimalU64(1),
            name: DisplayText::try_from("w".to_owned()).unwrap(),
            tabs: lomi_remote_protocol::rpc::BoundedList(vec![
                tab(
                    0xa1,
                    TerminalLayout::Split {
                        axis: SplitAxis::Horizontal,
                        first: Box::new(leaf(0x11)),
                        second: Box::new(leaf(0x12)),
                    },
                ),
                tab(0xa2, leaf(0x21)),
            ]),
        }
    }

    #[test]
    fn a_pane_moves_into_another_tab_along_the_given_axis() {
        let next = plan_terminal_move(
            &state(),
            &TerminalMoveLayout {
                pane_id: id(0x21),
                source_tab_id: id(0xa2),
                target_tab_id: id(0xa1),
                target_pane_id: id(0x12),
                placement: MovePlacement::After,
                axis: SplitAxis::Vertical,
            },
        )
        .unwrap();
        assert_eq!(next.tabs.0.len(), 1);
        let TerminalLayout::Split { second, .. } = &next.tabs.0[0].layout else {
            panic!()
        };
        assert_eq!(
            **second,
            TerminalLayout::Split {
                axis: SplitAxis::Vertical,
                first: Box::new(leaf(0x12)),
                second: Box::new(leaf(0x21)),
            }
        );
    }

    #[test]
    fn a_pane_moves_out_into_a_new_tab_after_the_target_tab() {
        let next = plan_terminal_move(
            &state(),
            &TerminalMoveLayout {
                pane_id: id(0x11),
                source_tab_id: id(0xa1),
                target_tab_id: id(0xa1),
                target_pane_id: id(0x11),
                placement: MovePlacement::NewTab,
                axis: SplitAxis::Horizontal,
            },
        );
        // A pane is never its own target, also for a new tab.
        assert_eq!(next, Err(TerminalMoveError::InvalidArgument));
        let next = plan_terminal_move(
            &state(),
            &TerminalMoveLayout {
                pane_id: id(0x11),
                source_tab_id: id(0xa1),
                target_tab_id: id(0xa1),
                target_pane_id: id(0x12),
                placement: MovePlacement::NewTab,
                axis: SplitAxis::Horizontal,
            },
        )
        .unwrap();
        let tabs = &next.tabs.0;
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[0].layout, leaf(0x12));
        assert_eq!(tabs[1].layout, leaf(0x11));
        assert_eq!(tabs[1].name, DisplayText::try_from("Tab 161".to_owned()).unwrap());
        assert_eq!(tabs[2].tab_id, id(0xa2));
    }
}
