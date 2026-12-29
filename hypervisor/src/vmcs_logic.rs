#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct State {
    pub ver: u64,
    pub activate: bool,
    pub is_launched: bool,
    pub dirty: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    Own,
    ShadowCopy,
    New,
}

pub fn beats(a: State, b: State) -> bool {
    a.ver > b.ver || (a.ver == b.ver && b.activate && !a.activate)
}

pub fn choose_copy(mine: Option<State>, other_one: Option<State>) -> Choice {
    match (mine, other_one) {
        (None, None) => Choice::New,
        (None, Some(_)) => Choice::ShadowCopy,
        (Some(m), Some(a)) if !m.dirty && a.ver > m.ver => Choice::ShadowCopy,
        _ => Choice::Own,
    }
}

pub fn published(s: State, ver: u64) -> State {
    State { ver, dirty: false, ..s }
}

pub fn close_reload(mine: Option<State>, other_one: Option<State>) -> bool {
    match (mine, other_one) {
        (None, Some(a)) => a.is_launched,
        (Some(m), Some(a)) => !m.dirty && a.ver > m.ver,
        _ => false,
    }
}

pub fn duplicate(mine: State, other_one: Option<State>) -> bool {
    match other_one {
        Some(a) => a.ver > mine.ver || (a.ver == mine.ver && !a.activate && !mine.activate),
        None => false,
    }
}