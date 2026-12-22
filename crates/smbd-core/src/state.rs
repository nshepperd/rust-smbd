use vstd::prelude::*;

#[cfg(verus_only)]
use crate::path::is_confined_path;
use crate::path::CanonicalRelPath;
use crate::policy::{authorize_path_op, AccessIntent, Principal, SharePolicy};
use crate::wire::select_dialect_311;
#[cfg(verus_only)]
use crate::SMB2_DIALECT_311;
use crate::{
    DELETE_ACCESS, FILE_READ_DATA, FILE_WRITE_DATA, READ_ONLY_ACCESS_MASK,
    READ_WRITE_ACCESS_MASK, WRITE_ACCESS_BITS,
};

verus! {

/// Hard resource limits per TCP connection to prevent state exhaustion.
pub const MAX_SESSIONS_PER_CONN: usize = 16;
pub const MAX_TREES_PER_CONN: usize = 32;
pub const MAX_HANDLES_PER_CONN: usize = 512;
pub const MAX_CREDITS: u32 = 512;
pub const MAX_SEEN_MSG_IDS: usize = 1024;

/// SMB2 Create Disposition values (MS-SMB2 2.2.13).
pub const FILE_SUPERSEDE: u32 = 0x0000_0000;
pub const FILE_OPEN: u32 = 0x0000_0001;
pub const FILE_CREATE: u32 = 0x0000_0002;
pub const FILE_OPEN_IF: u32 = 0x0000_0003;
pub const FILE_OVERWRITE: u32 = 0x0000_0004;
pub const FILE_OVERWRITE_IF: u32 = 0x0000_0005;

/// Connection protocol phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnPhase {
    Initial,
    Negotiated { dialect: u16, require_encryption: bool },
}

/// Lifecycle state of an SMB session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    InProgress,
    Active,
}

/// Per-session security metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEntry {
    pub session_id: u64,
    pub principal: Principal,
    pub state: SessionState,
    pub signing_required: bool,
    pub encryption_required: bool,
}

/// Per-tree connection metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub tree_id: u32,
    pub session_id: u64,
    pub share_id: u32,
}

/// Per-open-file handle metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub session_id: u64,
    pub tree_id: u32,
    pub share_id: u32,
    pub path: CanonicalRelPath,
    pub granted_access: u32,
    pub is_dir: bool,
}

/// State machine errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    NotNegotiated,
    AlreadyNegotiated,
    UnsupportedDialect,
    SessionNotFound,
    SessionNotActive,
    TransportSecurityRequired,
    TreeNotFound,
    HandleNotFound,
    AccessDenied,
    ResourceLimitReached,
    ReplayedMessageId,
    InsufficientCredits,
    InvalidParameter,
}

/// Specification: does `sessions` contain an `Active` session with `session_id`?
pub open spec fn has_active_session(sessions: Seq<SessionEntry>, session_id: u64) -> bool {
    exists|i: int|
        0 <= i < sessions.len()
            && (#[trigger] sessions[i]).session_id == session_id
            && sessions[i].state == SessionState::Active
}

/// Specification: does `trees` contain a tree matching `(tree_id, session_id, share_id)`?
pub open spec fn has_tree_owner(
    trees: Seq<TreeEntry>,
    tree_id: u32,
    session_id: u64,
    share_id: u32,
) -> bool {
    exists|i: int|
        0 <= i < trees.len()
            && (#[trigger] trees[i]).tree_id == tree_id
            && trees[i].session_id == session_id
            && trees[i].share_id == share_id
}

/// Specification: transport security requirement for an active session.
pub open spec fn transport_ok_spec(
    sess: SessionEntry,
    was_encrypted: bool,
    was_signed: bool,
) -> bool {
    match sess.principal {
        Principal::Authenticated { .. } => {
            if sess.encryption_required {
                was_encrypted
            } else {
                was_encrypted || was_signed
            }
        }
        Principal::Guest => true,
    }
}

/// Verified per-connection SMB 3.1.1 security state machine.
#[derive(Clone, Debug)]
pub struct ConnState {
    pub phase: ConnPhase,
    pub sessions: Vec<SessionEntry>,
    pub trees: Vec<TreeEntry>,
    pub handles: Vec<HandleEntry>,
    pub available_credits: u32,
    pub seen_message_ids: Vec<u64>,
}

impl ConnState {
    /// Core security invariant preserved by every state transition:
    /// 1. Initial phase has no sessions, trees, or handles.
    /// 2. Negotiated phase ALWAYS has `dialect == SMB2_DIALECT_311`.
    /// 3. Every tree belongs to an `Active` session.
    /// 4. Every handle belongs to an existing tree with matching `(tree_id, session_id, share_id)`,
    ///    and its path is formally confined to the share root.
    /// 5. Credits stay within `MAX_CREDITS`.
    pub open spec fn well_formed(&self) -> bool {
        &&& match self.phase {
            ConnPhase::Initial => {
                self.sessions@.len() == 0
                    && self.trees@.len() == 0
                    && self.handles@.len() == 0
            }
            ConnPhase::Negotiated { dialect, .. } => dialect == SMB2_DIALECT_311,
        }
        &&& forall|i: int|
            0 <= i < self.trees@.len() ==> has_active_session(
                self.sessions@,
                (#[trigger] self.trees@[i]).session_id,
            )
        &&& forall|i: int|
            0 <= i < self.handles@.len() ==> (
                has_tree_owner(
                    self.trees@,
                    (#[trigger] self.handles@[i]).tree_id,
                    self.handles@[i].session_id,
                    self.handles@[i].share_id,
                )
                    && is_confined_path(&self.handles@[i].path)
            )
        &&& self.available_credits <= MAX_CREDITS
    }

    /// Creates a new connection in the `Initial` phase.
    pub fn new() -> (res: Self)
        ensures
            res.well_formed(),
            res.phase == ConnPhase::Initial,
    {
        ConnState {
            phase: ConnPhase::Initial,
            sessions: Vec::new(),
            trees: Vec::new(),
            handles: Vec::new(),
            available_credits: 1,
            seen_message_ids: Vec::new(),
        }
    }

    /// Negotiates SMB 3.1.1 exclusively. Rejects re-negotiation and legacy-only dialect lists.
    pub fn negotiate(
        &mut self,
        dialects: &[u16],
        require_encryption: bool,
    ) -> (res: Result<u16, StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            match res {
                Ok(d) => d == SMB2_DIALECT_311
                    && final(self).phase == (ConnPhase::Negotiated {
                        dialect: SMB2_DIALECT_311,
                        require_encryption,
                    }),
                Err(_) => true,
            },
    {
        match self.phase {
            ConnPhase::Negotiated { .. } => return Err(StateError::AlreadyNegotiated),
            ConnPhase::Initial => {}
        }
        match select_dialect_311(dialects) {
            Some(d) => {
                self.phase = ConnPhase::Negotiated {
                    dialect: d,
                    require_encryption,
                };
                Ok(d)
            }
            None => Err(StateError::UnsupportedDialect),
        }
    }

    /// Checks whether a `MessageId` is fresh (anti-replay) and updates the credit balance.
    pub fn consume_message_id(
        &mut self,
        msg_id: u64,
        credit_charge: u16,
        credit_request: u16,
    ) -> (res: Result<u16, StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            res.is_ok() ==> forall|k: int|
                0 <= k < old(self).seen_message_ids@.len()
                    ==> old(self).seen_message_ids@[k] != msg_id,
    {
        let mut i: usize = 0;
        while i < self.seen_message_ids.len()
            invariant
                0 <= i <= self.seen_message_ids.len(),
                self.well_formed(),
                self.seen_message_ids@ == old(self).seen_message_ids@,
                forall|k: int| 0 <= k < i ==> self.seen_message_ids@[k] != msg_id,
            decreases self.seen_message_ids.len() - i,
        {
            if self.seen_message_ids[i] == msg_id {
                return Err(StateError::ReplayedMessageId);
            }
            i += 1;
        }

        let charge: u32 = if credit_charge == 0 { 1u32 } else { credit_charge as u32 };
        if charge > self.available_credits {
            // Allow initial NEGOTIATE (msg_id == 0) with 1 credit; otherwise require sufficient credits.
            if msg_id != 0 {
                return Err(StateError::InsufficientCredits);
            }
        }

        if self.seen_message_ids.len() >= MAX_SEEN_MSG_IDS {
            self.seen_message_ids.remove(0);
        }
        self.seen_message_ids.push(msg_id);

        let remaining = if charge <= self.available_credits {
            self.available_credits - charge
        } else {
            0
        };
        let req_credits: u32 = if credit_request == 0 { 1u32 } else { credit_request as u32 };
        let headroom = MAX_CREDITS - remaining;
        let grant: u32 = if req_credits > headroom { headroom } else { req_credits };
        let grant_clamped: u32 = if grant > 64 { 64 } else { grant };
        self.available_credits = remaining + grant_clamped;
        Ok(grant_clamped as u16)
    }

    /// Registers a new `InProgress` session during `SESSION_SETUP` round 1.
    pub fn start_session(&mut self, session_id: u64) -> (res: Result<(), StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        match self.phase {
            ConnPhase::Initial => return Err(StateError::NotNegotiated),
            ConnPhase::Negotiated { require_encryption, .. } => {
                if self.sessions.len() >= MAX_SESSIONS_PER_CONN {
                    return Err(StateError::ResourceLimitReached);
                }
                let mut i: usize = 0;
                while i < self.sessions.len()
                    invariant
                        0 <= i <= self.sessions.len(),
                        self.well_formed(),
                    decreases self.sessions.len() - i,
                {
                    if self.sessions[i].session_id == session_id {
                        return Err(StateError::InvalidParameter);
                    }
                    i += 1;
                }
                let ghost old_sessions = self.sessions@;
                self.sessions.push(SessionEntry {
                    session_id,
                    principal: Principal::Guest,
                    state: SessionState::InProgress,
                    signing_required: true,
                    encryption_required: require_encryption,
                });
                assert forall|t: int|
                    0 <= t < self.trees@.len() implies has_active_session(
                    self.sessions@,
                    (#[trigger] self.trees@[t]).session_id,
                ) by {
                    assert(has_active_session(old_sessions, self.trees@[t].session_id));
                    let idx = choose|k: int|
                        0 <= k < old_sessions.len()
                            && old_sessions[k].session_id == self.trees@[t].session_id
                            && old_sessions[k].state == SessionState::Active;
                    assert(self.sessions@[idx] == old_sessions[idx]);
                }
                Ok(())
            }
        }
    }

    /// Activates an existing `InProgress` session (or creates an `Active` session) after
    /// authentication succeeds.
    pub fn activate_session(
        &mut self,
        session_id: u64,
        principal: Principal,
        signing_required: bool,
        encryption_required: bool,
    ) -> (res: Result<(), StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        match self.phase {
            ConnPhase::Initial => return Err(StateError::NotNegotiated),
            ConnPhase::Negotiated { .. } => {}
        }
        let ghost old_sessions = self.sessions@;
        let mut i: usize = 0;
        while i < self.sessions.len()
            invariant
                0 <= i <= self.sessions.len(),
                self.well_formed(),
                self.sessions@ == old_sessions,
            decreases self.sessions.len() - i,
        {
            if self.sessions[i].session_id == session_id {
                let updated = SessionEntry {
                    session_id,
                    principal,
                    state: SessionState::Active,
                    signing_required,
                    encryption_required,
                };
                self.sessions.set(i, updated);
                assert forall|t: int|
                    0 <= t < self.trees@.len() implies has_active_session(
                    self.sessions@,
                    (#[trigger] self.trees@[t]).session_id,
                ) by {
                    assert(has_active_session(old_sessions, self.trees@[t].session_id));
                    let idx = choose|k: int|
                        0 <= k < old_sessions.len()
                            && old_sessions[k].session_id == self.trees@[t].session_id
                            && old_sessions[k].state == SessionState::Active;
                    if idx == (i as int) {
                        assert(self.sessions@[idx].session_id == session_id);
                        assert(self.sessions@[idx].state == SessionState::Active);
                    } else {
                        assert(self.sessions@[idx] == old_sessions[idx]);
                    }
                }
                return Ok(());
            }
            i += 1;
        }
        if self.sessions.len() >= MAX_SESSIONS_PER_CONN {
            return Err(StateError::ResourceLimitReached);
        }
        self.sessions.push(SessionEntry {
            session_id,
            principal,
            state: SessionState::Active,
            signing_required,
            encryption_required,
        });
        assert forall|t: int|
            0 <= t < self.trees@.len() implies has_active_session(
            self.sessions@,
            (#[trigger] self.trees@[t]).session_id,
        ) by {
            assert(has_active_session(old_sessions, self.trees@[t].session_id));
            let idx = choose|k: int|
                0 <= k < old_sessions.len()
                    && old_sessions[k].session_id == self.trees@[t].session_id
                    && old_sessions[k].state == SessionState::Active;
            assert(self.sessions@[idx] == old_sessions[idx]);
        }
        Ok(())
    }

    /// Removes an `InProgress` session (e.g. after a failed NTLMv2 login) so failed logins
    /// cannot exhaust `MAX_SESSIONS_PER_CONN`. Never removes an `Active` session.
    pub fn abort_in_progress_session(&mut self, session_id: u64)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        let mut new_sessions: Vec<SessionEntry> = Vec::new();
        let mut s: usize = 0;
        while s < self.sessions.len()
            invariant
                0 <= s <= self.sessions.len(),
                new_sessions@.len() <= s,
                self.well_formed(),
                forall|k: int|
                    0 <= k < s && self.sessions@[k].state == SessionState::Active
                        ==> has_active_session(new_sessions@, self.sessions@[k].session_id),
            decreases self.sessions.len() - s,
        {
            let se = self.sessions[s];
            let keep = match se.state {
                SessionState::Active => true,
                SessionState::InProgress => se.session_id != session_id,
            };
            if keep {
                let ghost prev_s = new_sessions@;
                new_sessions.push(se);
                assert forall|k: int|
                    0 <= k < s && self.sessions@[k].state == SessionState::Active
                    implies has_active_session(new_sessions@, self.sessions@[k].session_id) by {
                    assert(has_active_session(prev_s, self.sessions@[k].session_id));
                    let idx = choose|m: int|
                        0 <= m < prev_s.len()
                            && prev_s[m].session_id == self.sessions@[k].session_id
                            && prev_s[m].state == SessionState::Active;
                    assert(new_sessions@[idx] == prev_s[idx]);
                }
                assert(new_sessions@[new_sessions@.len() - 1] == se);
            }
            s += 1;
        }
        assert forall|k: int|
            0 <= k < self.trees@.len() implies has_active_session(
            new_sessions@,
            (#[trigger] self.trees@[k]).session_id,
        ) by {
            let idx = choose|m: int|
                0 <= m < self.sessions@.len()
                    && self.sessions@[m].session_id == self.trees@[k].session_id
                    && self.sessions@[m].state == SessionState::Active;
            assert(self.sessions@[idx].state == SessionState::Active);
        }
        self.sessions = new_sessions;
    }

    /// Verifies that `session_id` is `Active` and satisfies SMB 3.1.1 transport protection.
    ///
    /// Proved theorem: for any `Authenticated` session, `check_transport_security` returns `Ok`
    /// ONLY if the message was encrypted (when `encryption_required`) or encrypted/signed.
    pub fn check_transport_security(
        &self,
        session_id: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<SessionEntry, StateError>)
        requires
            self.well_formed(),
        ensures
            match res {
                Ok(sess) => sess.session_id == session_id
                    && sess.state == SessionState::Active
                    && has_active_session(self.sessions@, session_id)
                    && transport_ok_spec(sess, was_encrypted, was_signed)
                    && (match sess.principal {
                        Principal::Authenticated { .. } => {
                            was_encrypted || (!sess.encryption_required && was_signed)
                        }
                        Principal::Guest => true,
                    }),
                Err(_) => true,
            },
    {
        match self.phase {
            ConnPhase::Initial => return Err(StateError::NotNegotiated),
            ConnPhase::Negotiated { .. } => {}
        }
        let mut i: usize = 0;
        while i < self.sessions.len()
            invariant
                0 <= i <= self.sessions.len(),
                self.well_formed(),
            decreases self.sessions.len() - i,
        {
            let sess = self.sessions[i];
            if sess.session_id == session_id {
                match sess.state {
                    SessionState::Active => {}
                    SessionState::InProgress => return Err(StateError::SessionNotActive),
                }
                match sess.principal {
                    Principal::Authenticated { .. } => {
                        if sess.encryption_required && !was_encrypted {
                            return Err(StateError::TransportSecurityRequired);
                        }
                        if !was_encrypted && !was_signed {
                            return Err(StateError::TransportSecurityRequired);
                        }
                    }
                    Principal::Guest => {}
                }
                assert(0 <= (i as int) < self.sessions@.len());
                assert(self.sessions@[i as int] == sess);
                assert(has_active_session(self.sessions@, session_id));
                return Ok(sess);
            }
            i += 1;
        }
        Err(StateError::SessionNotFound)
    }

    /// Connects a tree for an active, transport-verified session.
    pub fn tree_connect(
        &mut self,
        session_id: u64,
        tree_id: u32,
        share_id: u32,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<Principal, StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        let sess = self.check_transport_security(session_id, was_encrypted, was_signed)?;
        if self.trees.len() >= MAX_TREES_PER_CONN {
            return Err(StateError::ResourceLimitReached);
        }
        let mut i: usize = 0;
        while i < self.trees.len()
            invariant
                0 <= i <= self.trees.len(),
                self.well_formed(),
            decreases self.trees.len() - i,
        {
            if self.trees[i].tree_id == tree_id {
                return Err(StateError::InvalidParameter);
            }
            i += 1;
        }
        let ghost old_trees = self.trees@;
        self.trees.push(TreeEntry {
            tree_id,
            session_id,
            share_id,
        });
        assert forall|h: int|
            0 <= h < self.handles@.len() implies has_tree_owner(
            self.trees@,
            (#[trigger] self.handles@[h]).tree_id,
            self.handles@[h].session_id,
            self.handles@[h].share_id,
        ) by {
            assert(has_tree_owner(
                old_trees,
                self.handles@[h].tree_id,
                self.handles@[h].session_id,
                self.handles@[h].share_id,
            ));
            let idx = choose|k: int|
                0 <= k < old_trees.len()
                    && old_trees[k].tree_id == self.handles@[h].tree_id
                    && old_trees[k].session_id == self.handles@[h].session_id
                    && old_trees[k].share_id == self.handles@[h].share_id;
            assert(self.trees@[idx] == old_trees[idx]);
        }
        Ok(sess.principal)
    }

    /// Disconnects a tree owned by `session_id` and immediately closes all handles on that tree.
    pub fn tree_disconnect(
        &mut self,
        session_id: u64,
        tree_id: u32,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<(), StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        let _sess = self.check_transport_security(session_id, was_encrypted, was_signed)?;

        // First find the tree owned by this session.
        let mut found_idx: Option<usize> = None;
        let mut i: usize = 0;
        while i < self.trees.len()
            invariant
                0 <= i <= self.trees.len(),
                self.well_formed(),
                match found_idx {
                    Some(idx) => 0 <= idx < self.trees@.len()
                        && self.trees@[idx as int].tree_id == tree_id
                        && self.trees@[idx as int].session_id == session_id,
                    None => true,
                },
            decreases self.trees.len() - i,
        {
            if self.trees[i].tree_id == tree_id && self.trees[i].session_id == session_id {
                found_idx = Some(i);
                break;
            }
            i += 1;
        }
        if found_idx.is_none() {
            return Err(StateError::TreeNotFound);
        }

        // Remove all handles belonging to `(session_id, tree_id)`.
        let mut new_handles: Vec<HandleEntry> = Vec::new();
        let mut h: usize = 0;
        while h < self.handles.len()
            invariant
                0 <= h <= self.handles.len(),
                self.well_formed(),
                forall|k: int|
                    0 <= k < new_handles@.len() ==> (
                        has_tree_owner(
                            self.trees@,
                            (#[trigger] new_handles@[k]).tree_id,
                            new_handles@[k].session_id,
                            new_handles@[k].share_id,
                        )
                            && is_confined_path(&new_handles@[k].path)
                            && !(new_handles@[k].tree_id == tree_id
                                && new_handles@[k].session_id == session_id)
                    ),
            decreases self.handles.len() - h,
        {
            if !(self.handles[h].tree_id == tree_id && self.handles[h].session_id == session_id) {
                let entry = self.handles[h].clone();
                new_handles.push(entry);
            }
            h += 1;
        }

        // Rebuild trees without `(session_id, tree_id)`.
        let mut new_trees: Vec<TreeEntry> = Vec::new();
        let mut t: usize = 0;
        while t < self.trees.len()
            invariant
                0 <= t <= self.trees.len(),
                self.well_formed(),
                forall|k: int|
                    0 <= k < new_trees@.len() ==> has_active_session(
                        self.sessions@,
                        (#[trigger] new_trees@[k]).session_id,
                    ),
                forall|k: int|
                    0 <= k < t
                        && !(self.trees@[k].tree_id == tree_id
                            && self.trees@[k].session_id == session_id) ==> has_tree_owner(
                        new_trees@,
                        self.trees@[k].tree_id,
                        self.trees@[k].session_id,
                        self.trees@[k].share_id,
                    ),
            decreases self.trees.len() - t,
        {
            let tr = self.trees[t];
            if !(tr.tree_id == tree_id && tr.session_id == session_id) {
                let ghost prev_new = new_trees@;
                new_trees.push(tr);
                assert forall|k: int|
                    0 <= k < t
                        && !(self.trees@[k].tree_id == tree_id
                            && self.trees@[k].session_id == session_id) implies has_tree_owner(
                    new_trees@,
                    self.trees@[k].tree_id,
                    self.trees@[k].session_id,
                    self.trees@[k].share_id,
                ) by {
                    assert(has_tree_owner(
                        prev_new,
                        self.trees@[k].tree_id,
                        self.trees@[k].session_id,
                        self.trees@[k].share_id,
                    ));
                    let idx = choose|m: int|
                        0 <= m < prev_new.len()
                            && prev_new[m].tree_id == self.trees@[k].tree_id
                            && prev_new[m].session_id == self.trees@[k].session_id
                            && prev_new[m].share_id == self.trees@[k].share_id;
                    assert(new_trees@[idx] == prev_new[idx]);
                }
                assert(new_trees@[new_trees@.len() - 1] == tr);
            }
            t += 1;
        }

        assert forall|k: int|
            0 <= k < new_handles@.len() implies has_tree_owner(
            new_trees@,
            (#[trigger] new_handles@[k]).tree_id,
            new_handles@[k].session_id,
            new_handles@[k].share_id,
        ) by {
            let idx = choose|m: int|
                0 <= m < self.trees@.len()
                    && self.trees@[m].tree_id == new_handles@[k].tree_id
                    && self.trees@[m].session_id == new_handles@[k].session_id
                    && self.trees@[m].share_id == new_handles@[k].share_id;
            assert(!(self.trees@[idx].tree_id == tree_id
                && self.trees@[idx].session_id == session_id));
        }

        self.trees = new_trees;
        self.handles = new_handles;
        Ok(())
    }

    /// Logs off a session and immediately revokes all trees and handles owned by that session.
    pub fn logoff_session(
        &mut self,
        session_id: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<(), StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        let _sess = self.check_transport_security(session_id, was_encrypted, was_signed)?;

        // Filter out all handles owned by `session_id`.
        let mut new_handles: Vec<HandleEntry> = Vec::new();
        let mut h: usize = 0;
        while h < self.handles.len()
            invariant
                0 <= h <= self.handles.len(),
                self.well_formed(),
                forall|k: int|
                    0 <= k < new_handles@.len() ==> (
                        has_tree_owner(
                            self.trees@,
                            (#[trigger] new_handles@[k]).tree_id,
                            new_handles@[k].session_id,
                            new_handles@[k].share_id,
                        )
                            && is_confined_path(&new_handles@[k].path)
                            && new_handles@[k].session_id != session_id
                    ),
            decreases self.handles.len() - h,
        {
            if self.handles[h].session_id != session_id {
                new_handles.push(self.handles[h].clone());
            }
            h += 1;
        }

        // Filter out all trees owned by `session_id`.
        let mut new_trees: Vec<TreeEntry> = Vec::new();
        let mut t: usize = 0;
        while t < self.trees.len()
            invariant
                0 <= t <= self.trees.len(),
                self.well_formed(),
                forall|k: int|
                    0 <= k < new_trees@.len() ==> (
                        has_active_session(
                            self.sessions@,
                            (#[trigger] new_trees@[k]).session_id,
                        )
                            && new_trees@[k].session_id != session_id
                    ),
                forall|k: int|
                    0 <= k < t && self.trees@[k].session_id != session_id ==> has_tree_owner(
                        new_trees@,
                        self.trees@[k].tree_id,
                        self.trees@[k].session_id,
                        self.trees@[k].share_id,
                    ),
            decreases self.trees.len() - t,
        {
            let tr = self.trees[t];
            if tr.session_id != session_id {
                let ghost prev_new = new_trees@;
                new_trees.push(tr);
                assert forall|k: int|
                    0 <= k < t && self.trees@[k].session_id != session_id implies has_tree_owner(
                    new_trees@,
                    self.trees@[k].tree_id,
                    self.trees@[k].session_id,
                    self.trees@[k].share_id,
                ) by {
                    assert(has_tree_owner(
                        prev_new,
                        self.trees@[k].tree_id,
                        self.trees@[k].session_id,
                        self.trees@[k].share_id,
                    ));
                    let idx = choose|m: int|
                        0 <= m < prev_new.len()
                            && prev_new[m].tree_id == self.trees@[k].tree_id
                            && prev_new[m].session_id == self.trees@[k].session_id
                            && prev_new[m].share_id == self.trees@[k].share_id;
                    assert(new_trees@[idx] == prev_new[idx]);
                }
                assert(new_trees@[new_trees@.len() - 1] == tr);
            }
            t += 1;
        }

        // Filter out `session_id` from `sessions`.
        let mut new_sessions: Vec<SessionEntry> = Vec::new();
        let mut s: usize = 0;
        while s < self.sessions.len()
            invariant
                0 <= s <= self.sessions.len(),
                self.well_formed(),
                forall|k: int|
                    0 <= k < s
                        && self.sessions@[k].session_id != session_id
                        && self.sessions@[k].state == SessionState::Active ==> has_active_session(
                        new_sessions@,
                        self.sessions@[k].session_id,
                    ),
            decreases self.sessions.len() - s,
        {
            let se = self.sessions[s];
            if se.session_id != session_id {
                let ghost prev_s = new_sessions@;
                new_sessions.push(se);
                assert forall|k: int|
                    0 <= k < s
                        && self.sessions@[k].session_id != session_id
                        && self.sessions@[k].state == SessionState::Active
                    implies has_active_session(new_sessions@, self.sessions@[k].session_id) by {
                    assert(has_active_session(prev_s, self.sessions@[k].session_id));
                    let idx = choose|m: int|
                        0 <= m < prev_s.len()
                            && prev_s[m].session_id == self.sessions@[k].session_id
                            && prev_s[m].state == SessionState::Active;
                    assert(new_sessions@[idx] == prev_s[idx]);
                }
                assert(new_sessions@[new_sessions@.len() - 1] == se);
            }
            s += 1;
        }

        assert forall|k: int|
            0 <= k < new_trees@.len() implies has_active_session(
            new_sessions@,
            (#[trigger] new_trees@[k]).session_id,
        ) by {
            let idx = choose|m: int|
                0 <= m < self.sessions@.len()
                    && self.sessions@[m].session_id == new_trees@[k].session_id
                    && self.sessions@[m].state == SessionState::Active;
            assert(self.sessions@[idx].session_id != session_id);
        }

        assert forall|k: int|
            0 <= k < new_handles@.len() implies has_tree_owner(
            new_trees@,
            (#[trigger] new_handles@[k]).tree_id,
            new_handles@[k].session_id,
            new_handles@[k].share_id,
        ) by {
            let idx = choose|m: int|
                0 <= m < self.trees@.len()
                    && self.trees@[m].tree_id == new_handles@[k].tree_id
                    && self.trees@[m].session_id == new_handles@[k].session_id
                    && self.trees@[m].share_id == new_handles@[k].share_id;
            assert(self.trees@[idx].session_id != session_id);
        }

        self.sessions = new_sessions;
        self.trees = new_trees;
        self.handles = new_handles;
        Ok(())
    }

    /// Opens a file or directory handle after verifying:
    /// 1. Session is active and meets transport security requirements.
    /// 2. Tree `(tree_id, session_id)` exists and matches `share_id`.
    /// 3. Path is formally confined to the share root.
    /// 4. Share policy authorizes the requested read/write/create intent.
    /// 5. Granted access mask never contains write bits unless write is authorized.
    pub fn open_handle(
        &mut self,
        session_id: u64,
        tree_id: u32,
        share_id: u32,
        policy: &SharePolicy,
        path: CanonicalRelPath,
        desired_access: u32,
        create_disposition: u32,
        is_dir: bool,
        file_id_persistent: u64,
        file_id_volatile: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<(u32, Principal), StateError>)
        requires
            old(self).well_formed(),
            is_confined_path(&path),
        ensures
            final(self).well_formed(),
            match res {
                Ok((granted, principal)) => {
                    crate::policy::path_op_authorized_spec(
                        principal,
                        policy,
                        &path,
                        &AccessIntent::Read,
                    )
                        && ((granted & WRITE_ACCESS_BITS) == 0
                            || crate::policy::path_op_authorized_spec(
                                principal,
                                policy,
                                &path,
                                &AccessIntent::Write,
                            ))
                }
                Err(_) => true,
            },
    {
        let sess = self.check_transport_security(session_id, was_encrypted, was_signed)?;

        // Verify tree ownership.
        let mut tree_ok = false;
        let mut t: usize = 0;
        while t < self.trees.len()
            invariant
                0 <= t <= self.trees.len(),
                self.well_formed(),
                tree_ok ==> has_tree_owner(self.trees@, tree_id, session_id, share_id),
            decreases self.trees.len() - t,
        {
            if self.trees[t].tree_id == tree_id
                && self.trees[t].session_id == session_id
                && self.trees[t].share_id == share_id
            {
                assert(self.trees@[t as int].tree_id == tree_id);
                tree_ok = true;
                break;
            }
            t += 1;
        }
        if !tree_ok {
            return Err(StateError::TreeNotFound);
        }

        if self.handles.len() >= MAX_HANDLES_PER_CONN {
            return Err(StateError::ResourceLimitReached);
        }

        let wants_write = (desired_access & WRITE_ACCESS_BITS) != 0;
        let wants_create = create_disposition != FILE_OPEN;

        // Authorize read access first.
        if authorize_path_op(sess.principal, policy, &path, &AccessIntent::Read).is_err() {
            return Err(StateError::AccessDenied);
        }

        // Authorize write/create if requested.
        let write_allowed =
            authorize_path_op(sess.principal, policy, &path, &AccessIntent::Write).is_ok();
        if wants_write && !write_allowed {
            return Err(StateError::AccessDenied);
        }
        if wants_create {
            if authorize_path_op(sess.principal, policy, &path, &AccessIntent::Create).is_err() {
                return Err(StateError::AccessDenied);
            }
        }

        let granted_access = if write_allowed {
            READ_WRITE_ACCESS_MASK
        } else {
            assert((READ_ONLY_ACCESS_MASK & WRITE_ACCESS_BITS) == 0) by (bit_vector);
            READ_ONLY_ACCESS_MASK
        };

        self.handles.push(HandleEntry {
            file_id_persistent,
            file_id_volatile,
            session_id,
            tree_id,
            share_id,
            path,
            granted_access,
            is_dir,
        });
        Ok((granted_access, sess.principal))
    }

    /// Looks up a handle owned by the exact `(session_id, tree_id, fid_p, fid_v)` tuple
    /// after enforcing session transport security.
    pub fn lookup_handle(
        &self,
        session_id: u64,
        tree_id: u32,
        fid_p: u64,
        fid_v: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<usize, StateError>)
        requires
            self.well_formed(),
        ensures
            match res {
                Ok(idx) => 0 <= idx < self.handles@.len()
                    && self.handles@[idx as int].session_id == session_id
                    && self.handles@[idx as int].tree_id == tree_id
                    && self.handles@[idx as int].file_id_persistent == fid_p
                    && self.handles@[idx as int].file_id_volatile == fid_v,
                Err(_) => true,
            },
    {
        let _sess = self.check_transport_security(session_id, was_encrypted, was_signed)?;
        let mut i: usize = 0;
        while i < self.handles.len()
            invariant
                0 <= i <= self.handles.len(),
                self.well_formed(),
            decreases self.handles.len() - i,
        {
            let h = &self.handles[i];
            if h.session_id == session_id
                && h.tree_id == tree_id
                && h.file_id_persistent == fid_p
                && h.file_id_volatile == fid_v
            {
                return Ok(i);
            }
            i += 1;
        }
        Err(StateError::HandleNotFound)
    }

    /// Authorizes a READ operation on a handle, proving ownership and `FILE_READ_DATA`.
    pub fn authorize_handle_read(
        &self,
        session_id: u64,
        tree_id: u32,
        fid_p: u64,
        fid_v: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<usize, StateError>)
        requires
            self.well_formed(),
        ensures
            match res {
                Ok(idx) => 0 <= idx < self.handles@.len()
                    && self.handles@[idx as int].session_id == session_id
                    && self.handles@[idx as int].tree_id == tree_id
                    && (self.handles@[idx as int].granted_access & FILE_READ_DATA) != 0,
                Err(_) => true,
            },
    {
        let idx = self.lookup_handle(session_id, tree_id, fid_p, fid_v, was_encrypted, was_signed)?;
        if (self.handles[idx].granted_access & FILE_READ_DATA) == 0 {
            return Err(StateError::AccessDenied);
        }
        Ok(idx)
    }

    /// Authorizes a WRITE operation on a handle, proving ownership and `FILE_WRITE_DATA`.
    pub fn authorize_handle_write(
        &self,
        session_id: u64,
        tree_id: u32,
        fid_p: u64,
        fid_v: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<usize, StateError>)
        requires
            self.well_formed(),
        ensures
            match res {
                Ok(idx) => 0 <= idx < self.handles@.len()
                    && self.handles@[idx as int].session_id == session_id
                    && self.handles@[idx as int].tree_id == tree_id
                    && (self.handles@[idx as int].granted_access & FILE_WRITE_DATA) != 0,
                Err(_) => true,
            },
    {
        let idx = self.lookup_handle(session_id, tree_id, fid_p, fid_v, was_encrypted, was_signed)?;
        if (self.handles[idx].granted_access & FILE_WRITE_DATA) == 0 {
            return Err(StateError::AccessDenied);
        }
        Ok(idx)
    }

    /// Authorizes a DELETE operation on a handle, proving ownership and `DELETE_ACCESS`.
    pub fn authorize_handle_delete(
        &self,
        session_id: u64,
        tree_id: u32,
        fid_p: u64,
        fid_v: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<usize, StateError>)
        requires
            self.well_formed(),
        ensures
            match res {
                Ok(idx) => 0 <= idx < self.handles@.len()
                    && self.handles@[idx as int].session_id == session_id
                    && self.handles@[idx as int].tree_id == tree_id
                    && (self.handles@[idx as int].granted_access & DELETE_ACCESS) != 0,
                Err(_) => true,
            },
    {
        let idx = self.lookup_handle(session_id, tree_id, fid_p, fid_v, was_encrypted, was_signed)?;
        if (self.handles[idx].granted_access & DELETE_ACCESS) == 0 {
            return Err(StateError::AccessDenied);
        }
        Ok(idx)
    }

    /// Closes a handle owned by `(session_id, tree_id, fid_p, fid_v)`.
    pub fn close_handle(
        &mut self,
        session_id: u64,
        tree_id: u32,
        fid_p: u64,
        fid_v: u64,
        was_encrypted: bool,
        was_signed: bool,
    ) -> (res: Result<HandleEntry, StateError>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
    {
        let idx = self.lookup_handle(session_id, tree_id, fid_p, fid_v, was_encrypted, was_signed)?;
        let removed = self.handles.remove(idx);
        Ok(removed)
    }
}

} // verus!
