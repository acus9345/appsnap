//! Strictly read-only, background-only Windows UI Automation (`[ui]`) collector.
//!
//! Enforces **ADR-008**: never calls `SetForegroundWindow`, `ShowWindow`,
//! `SetFocus`, or any mutating UIA pattern (`Invoke`, `SetValue`, `Toggle`, etc.).
//! Walks the control tree off the calling thread with an explicit timeout and
//! hard node/depth caps (`MAX_UI_NODES`).

use std::sync::atomic::{AtomicUsize, Ordering};

use appsnap_core::{CollectorError, UiSection};
#[cfg(windows)]
use appsnap_core::{MAX_UI_NODES, UiNode};

/// Maximum control-tree nesting depth walked by the UIA collector.
pub const MAX_UIA_DEPTH: u16 = 24;
/// Hard ceiling on raw UIA elements visited (including skipped wrappers) so a
/// huge or cyclic provider cannot spin indefinitely.
pub const MAX_UIA_VISITED: usize = 8_000;
/// Maximum concurrent UIA worker threads allowed in flight at once (bounds
/// detached threads if a hung UIA provider repeatedly times out in long-lived
/// `appsnap mcp` sessions).
pub const MAX_CONCURRENT_UIA_WORKERS: usize = 4;

static ACTIVE_UIA_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Returns the current number of active (including timed-out, not-yet-exited)
/// UIA worker threads.
#[must_use]
pub fn active_uia_worker_count() -> usize {
    ACTIVE_UIA_WORKERS.load(Ordering::Acquire)
}

/// RAII slot guard bounding concurrent UIA worker threads.
#[derive(Debug)]
pub struct UiaWorkerSlot<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for UiaWorkerSlot<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Attempts to acquire a worker slot up to `limit` using an atomic CAS loop.
#[must_use]
pub fn try_acquire_worker_slot(counter: &AtomicUsize, limit: usize) -> Option<UiaWorkerSlot<'_>> {
    let mut current = counter.load(Ordering::Acquire);
    while current < limit {
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(UiaWorkerSlot { counter }),
            Err(observed) => current = observed,
        }
    }
    None
}

/// Result of a background UIA window tree capture.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UiaCapture {
    pub section: UiSection,
    pub focus_ref: Option<String>,
}

/// Maps a Win32 `UIA_CONTROLTYPE_ID` integer to a compact normalized role name
/// aligned with `appsnap_core::UiNode` priority heuristics.
#[must_use]
pub fn map_control_type_id(control_type_id: i32) -> &'static str {
    match control_type_id {
        50000 => "button",
        50001 => "calendar",
        50002 => "checkbox",
        50003 => "combobox",
        50004 => "input",
        50005 => "link",
        50006 => "image",
        50007 => "listitem",
        50008 => "list",
        50009 => "menu",
        50010 => "menubar",
        50011 => "menuitem",
        50012 => "progressbar",
        50013 => "radio",
        50014 => "scrollbar",
        50015 => "slider",
        50016 => "spinner",
        50017 => "status",
        50018 => "tablist",
        50019 => "tab",
        50020 => "text",
        50021 => "toolbar",
        50022 => "tooltip",
        50023 => "tree",
        50024 => "treeitem",
        50025 => "custom",
        50026 => "group",
        50027 => "thumb",
        50028 => "grid",
        50029 => "dataitem",
        50030 => "document",
        50031 => "splitbutton",
        50032 => "window",
        50033 => "pane",
        50034 => "header",
        50035 => "headeritem",
        50036 => "table",
        50037 => "titlebar",
        50038 => "separator",
        50039 => "semanticzoom",
        50040 => "appbar",
        _ => "control",
    }
}

/// Returns `true` when a UIA node belongs to non-client window chrome that
/// should be skipped along with its subtree (title bar, minimize/maximize/close
/// system menu, window resize thumbs).
#[must_use]
pub fn should_skip_chrome_node(control_type_id: i32, name: &str, depth: u16) -> bool {
    // 50037 = UIA_TitleBarControlTypeId (contains Min/Max/Close & system menu).
    if control_type_id == 50037 {
        return true;
    }
    // 50010 = UIA_MenuBarControlTypeId named "System" is the Alt+Space window menu.
    if control_type_id == 50010 && depth <= 1 && name.eq_ignore_ascii_case("system") {
        return true;
    }
    // 50027 = UIA_ThumbControlTypeId or 50014 = UIA_ScrollBarControlTypeId at top chrome level.
    if control_type_id == 50027 && depth <= 1 {
        return true;
    }
    false
}

/// Returns `true` if a container node carries no semantic information of its own
/// and can be flattened (still walking its children at the same depth).
#[must_use]
pub fn is_empty_layout_wrapper(
    role: &str,
    name: &str,
    value: Option<&str>,
    states: &[String],
) -> bool {
    matches!(
        role,
        "pane" | "group" | "custom" | "scrollbar" | "separator"
    ) && name.trim().is_empty()
        && value.is_none()
        && states.is_empty()
}

/// Captures a background, read-only UIA control tree for the given top-level
/// window handle (`hwnd`), bounded to `MAX_UI_NODES` and `timeout_ms`.
pub fn collect_window_ui(hwnd: isize, timeout_ms: u64) -> Result<UiaCapture, CollectorError> {
    if hwnd == 0 {
        return Err(CollectorError::TargetNotFound(
            "invalid null window handle".to_string(),
        ));
    }
    platform::collect_window_ui(hwnd, timeout_ms)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::UI::Accessibility::{
        CUIAutomation, ExpandCollapseState_Collapsed, ExpandCollapseState_Expanded, IUIAutomation,
        IUIAutomationElement, IUIAutomationExpandCollapsePattern,
        IUIAutomationSelectionItemPattern, IUIAutomationTogglePattern, IUIAutomationTreeWalker,
        IUIAutomationValuePattern, ToggleState_Indeterminate, ToggleState_On,
        UIA_ExpandCollapsePatternId, UIA_SelectionItemPatternId, UIA_TogglePatternId,
        UIA_ValuePatternId,
    };

    const MAX_VALUE_CHARS: usize = 512;

    struct ComGuard {
        should_uninit: bool,
    }

    impl ComGuard {
        fn init() -> Result<Self, CollectorError> {
            // SAFETY: Initializes COM on this dedicated UIA worker thread.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                })
            } else {
                // RPC_E_CHANGED_MODE (0x80010106) means COM is already initialized
                // with a different apartment on this thread; usable without uninit.
                const RPC_E_CHANGED_MODE: i32 = -2147417850;
                if hr.0 == RPC_E_CHANGED_MODE {
                    Ok(Self {
                        should_uninit: false,
                    })
                } else {
                    Err(CollectorError::Other(format!(
                        "CoInitializeEx failed: {hr:?}"
                    )))
                }
            }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches a successful `CoInitializeEx` on this same thread.
                unsafe { CoUninitialize() };
            }
        }
    }

    pub(super) fn collect_window_ui(
        hwnd: isize,
        timeout_ms: u64,
    ) -> Result<UiaCapture, CollectorError> {
        let effective_timeout_ms = timeout_ms.max(250);
        let timeout = Duration::from_millis(effective_timeout_ms);
        let Some(slot) = try_acquire_worker_slot(&ACTIVE_UIA_WORKERS, MAX_CONCURRENT_UIA_WORKERS)
        else {
            return Err(CollectorError::Timeout {
                collector: "native-uia".to_string(),
                timeout_ms: effective_timeout_ms,
            });
        };
        let (tx, rx) = mpsc::channel();

        thread::Builder::new()
            .name("appsnap-uia".to_string())
            .spawn(move || {
                let _slot = slot;
                let deadline = Instant::now() + timeout;
                let res = walk_window_on_thread(hwnd, deadline);
                let _ = tx.send(res);
            })
            .map_err(|e| CollectorError::Other(format!("failed to spawn UIA thread: {e}")))?;

        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(CollectorError::Timeout {
                collector: "native-uia".to_string(),
                timeout_ms: effective_timeout_ms,
            }),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(CollectorError::Other(
                "UIA worker thread exited unexpectedly".to_string(),
            )),
        }
    }

    fn walk_window_on_thread(hwnd: isize, deadline: Instant) -> Result<UiaCapture, CollectorError> {
        let _com = ComGuard::init()?;

        // SAFETY: COM is initialized on this thread; `CUIAutomation` is a standard
        // in-proc read-only UI Automation client object.
        let automation: IUIAutomation =
            unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| CollectorError::Other(format!("CUIAutomation init failed: {e}")))?;

        let raw_hwnd = HWND(hwnd as *mut c_void);
        // SAFETY: Read-only lookup of root element for `hwnd` (never focuses window).
        let root = unsafe { automation.ElementFromHandle(raw_hwnd) }
            .map_err(|e| CollectorError::Other(format!("UIA ElementFromHandle failed: {e}")))?;
        // SAFETY: Standard UIA control view tree walker.
        let walker = unsafe { automation.ControlViewWalker() }
            .map_err(|e| CollectorError::Other(format!("UIA ControlViewWalker failed: {e}")))?;

        let mut state = WalkState {
            nodes: Vec::new(),
            total_emitted_or_counted: 0,
            visited: 0,
            truncated: false,
            focus_ref: None,
            deadline,
        };

        // Start from the children of the top-level window so the window itself
        // doesn't consume depth 0, while skipping title bar / system chrome.
        walk_children(&walker, &root, 0, &mut state);

        Ok(UiaCapture {
            section: UiSection {
                total_count: Some(state.total_emitted_or_counted.max(state.nodes.len())),
                truncated: state.truncated,
                nodes: state.nodes,
            },
            focus_ref: state.focus_ref,
        })
    }

    struct WalkState {
        nodes: Vec<UiNode>,
        total_emitted_or_counted: usize,
        visited: usize,
        truncated: bool,
        focus_ref: Option<String>,
        deadline: Instant,
    }

    fn walk_children(
        walker: &IUIAutomationTreeWalker,
        parent: &IUIAutomationElement,
        depth: u16,
        state: &mut WalkState,
    ) {
        if depth > MAX_UIA_DEPTH {
            state.truncated = true;
            return;
        }

        // SAFETY: Read-only tree traversal.
        let Ok(mut current) = (unsafe { walker.GetFirstChildElement(parent) }) else {
            return;
        };

        loop {
            if Instant::now() >= state.deadline || state.visited >= MAX_UIA_VISITED {
                state.truncated = true;
                return;
            }
            state.visited += 1;

            let control_type = unsafe { current.CurrentControlType() }.map_or(0, |ct| ct.0);
            let name = unsafe { current.CurrentName() }
                .map(|b| b.to_string())
                .unwrap_or_default();
            let trimmed_name = name.trim();

            if !should_skip_chrome_node(control_type, trimmed_name, depth) {
                let role = map_control_type_id(control_type);
                let (value, states, is_focused) = read_element_state(&current);

                let next_depth =
                    if is_empty_layout_wrapper(role, trimmed_name, value.as_deref(), &states) {
                        depth
                    } else {
                        state.total_emitted_or_counted += 1;
                        if state.nodes.len() < MAX_UI_NODES {
                            let id = format!("e{}", state.nodes.len() + 1);
                            if is_focused && state.focus_ref.is_none() {
                                state.focus_ref = Some(id.clone());
                            }
                            let bounds = read_bounds(&current);
                            state.nodes.push(UiNode {
                                id,
                                role: role.to_string(),
                                name: trimmed_name.to_string(),
                                value,
                                states,
                                depth,
                                bounds,
                            });
                        } else {
                            state.truncated = true;
                        }
                        depth.saturating_add(1)
                    };

                if state.nodes.len() < MAX_UI_NODES && state.visited < MAX_UIA_VISITED {
                    walk_children(walker, &current, next_depth, state);
                } else if state.nodes.len() >= MAX_UI_NODES {
                    // Keep counting would be expensive over UIA IPC; mark truncated and stop.
                    state.truncated = true;
                    return;
                }
            }

            // SAFETY: Read-only tree traversal to next sibling.
            match unsafe { walker.GetNextSiblingElement(&current) } {
                Ok(next) => current = next,
                Err(_) => break,
            }
        }
    }

    fn read_element_state(el: &IUIAutomationElement) -> (Option<String>, Vec<String>, bool) {
        let mut states = Vec::new();

        // SAFETY: All calls below are read-only UIA property and pattern getters.
        let is_focused = unsafe { el.CurrentHasKeyboardFocus() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        if is_focused {
            states.push("focused".to_string());
        }

        if let Ok(enabled) = unsafe { el.CurrentIsEnabled() }
            && !enabled.as_bool()
        {
            states.push("disabled".to_string());
        }

        if let Ok(offscreen) = unsafe { el.CurrentIsOffscreen() }
            && offscreen.as_bool()
        {
            states.push("offscreen".to_string());
        }

        let is_password = unsafe { el.CurrentIsPassword() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        if is_password {
            states.push("protected".to_string());
        }

        // Toggle state (checkbox / switch).
        if let Ok(toggle) =
            unsafe { el.GetCurrentPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId) }
            && let Ok(ts) = unsafe { toggle.CurrentToggleState() }
        {
            if ts == ToggleState_On {
                states.push("checked".to_string());
            } else if ts == ToggleState_Indeterminate {
                states.push("indeterminate".to_string());
            }
        }

        // Selection state (tab / listitem / radio).
        if let Ok(sel) = unsafe {
            el.GetCurrentPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
        } && let Ok(is_sel) = unsafe { sel.CurrentIsSelected() }
            && is_sel.as_bool()
        {
            states.push("selected".to_string());
        }

        // Expand/collapse state (combobox / treeitem / accordion).
        if let Ok(ec) = unsafe {
            el.GetCurrentPatternAs::<IUIAutomationExpandCollapsePattern>(
                UIA_ExpandCollapsePatternId,
            )
        } && let Ok(ec_state) = unsafe { ec.CurrentExpandCollapseState() }
        {
            if ec_state == ExpandCollapseState_Expanded {
                states.push("expanded".to_string());
            } else if ec_state == ExpandCollapseState_Collapsed {
                states.push("collapsed".to_string());
            }
        }

        let value = if is_password {
            Some("<REDACTED>".to_string())
        } else if let Ok(vp) =
            unsafe { el.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId) }
        {
            unsafe { vp.CurrentValue() }.ok().and_then(|bstr| {
                let s = bstr.to_string();
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(truncate_chars(trimmed, MAX_VALUE_CHARS))
                }
            })
        } else {
            None
        };

        (value, states, is_focused)
    }

    fn read_bounds(el: &IUIAutomationElement) -> Option<(i32, i32, i32, i32)> {
        // SAFETY: Read-only bounding rect property query.
        let rect: RECT = unsafe { el.CurrentBoundingRectangle() }.ok()?;
        let width = rect.right.saturating_sub(rect.left);
        let height = rect.bottom.saturating_sub(rect.top);
        if width <= 0 && height <= 0 {
            None
        } else {
            Some((rect.left, rect.top, width, height))
        }
    }

    fn truncate_chars(input: &str, max_chars: usize) -> String {
        if input.chars().count() <= max_chars {
            return input.to_string();
        }
        let mut out: String = input.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub(super) fn collect_window_ui(
        _hwnd: isize,
        _timeout_ms: u64,
    ) -> Result<UiaCapture, CollectorError> {
        Err(CollectorError::Unsupported(
            "Windows UI Automation is only supported on Windows".to_string(),
        ))
    }
}
