use crate::{AppWindow, ParticipantTile, name_initial};
use core_media::DecodedRgbaFrame;
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel, Weak,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const SCREEN_TILE_PEER_ID: i32 = -1;
const GRID_GAP: f32 = 8.0;

static LAST_CALL: AtomicU64 = AtomicU64::new(0);
static SHOWN_CALL: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static SCREEN: RefCell<CallScreen> = RefCell::new(CallScreen::default());
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Picture {
    Camera(u16),
    Screen(u16),
    MyCamera,
    MyScreen,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) struct PersonView {
    pub id: u16,
    pub name: String,
    pub cam_on: bool,
    pub screen_on: bool,
    pub muted: bool,
    pub speaking: bool,
    pub screen_audio: bool,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) struct CallView {
    pub hosting: bool,
    pub people: Vec<PersonView>,
    pub me: PersonView,
    pub on_stage: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Presenter {
    Me,
    Person(u16),
}

impl CallView {
    fn presenter(&self) -> Option<Presenter> {
        if self.me.screen_on && !cfg!(target_os = "android") {
            return Some(Presenter::Me);
        }
        self.people
            .iter()
            .find(|person| person.screen_on)
            .map(|person| Presenter::Person(person.id))
    }

    fn person(&self, id: u16) -> Option<&PersonView> {
        self.people.iter().find(|person| person.id == id)
    }

    fn shows(&self, picture: Picture) -> bool {
        match picture {
            Picture::Camera(id) => self.person(id).is_some_and(|person| person.cam_on),
            Picture::Screen(id) => self.person(id).is_some_and(|person| person.screen_on),
            Picture::MyCamera => self.me.cam_on,
            Picture::MyScreen => self.me.screen_on,
        }
    }
}

#[derive(Default)]
struct Mailbox {
    view: Option<CallView>,
    pictures: HashMap<Picture, SharedPixelBuffer<Rgba8Pixel>>,
    on_its_way: bool,
}

pub(crate) struct CallUi {
    window: Weak<AppWindow>,
    call: u64,
    mailbox: Arc<Mutex<Mailbox>>,
    last_view: RefCell<Option<CallView>>,
}

impl CallUi {
    pub fn new(ui: &AppWindow) -> Self {
        let call = LAST_CALL.fetch_add(1, Ordering::AcqRel) + 1;
        SHOWN_CALL.store(call, Ordering::Release);
        Self {
            window: ui.as_weak(),
            call,
            mailbox: Arc::default(),
            last_view: RefCell::default(),
        }
    }

    #[cfg(test)]
    pub fn without_window() -> Self {
        Self {
            window: Weak::default(),
            call: 0,
            mailbox: Arc::default(),
            last_view: RefCell::default(),
        }
    }

    #[cfg(test)]
    pub fn take_waiting_pictures(&self) -> Vec<Picture> {
        let mut mail = self.mailbox.lock().unwrap();
        mail.pictures.drain().map(|(picture, _)| picture).collect()
    }

    pub fn update(&self, change: impl FnOnce(&AppWindow) + Send + 'static) {
        let call = self.call;
        let _ = self.window.upgrade_in_event_loop(move |ui| {
            if SHOWN_CALL.load(Ordering::Acquire) == call {
                change(&ui);
            }
        });
    }

    pub fn show(&self, view: CallView) {
        if self.last_view.borrow().as_ref() == Some(&view) {
            return;
        }
        *self.last_view.borrow_mut() = Some(view.clone());
        self.post(|mail| mail.view = Some(view));
    }

    pub fn show_picture(&self, picture: Picture, frame: &DecodedRgbaFrame) {
        let mut pixels =
            SharedPixelBuffer::<Rgba8Pixel>::new(frame.width as u32, frame.height as u32);
        pixels.make_mut_bytes().copy_from_slice(&frame.rgba);
        self.post(|mail| {
            mail.pictures.insert(picture, pixels);
        });
    }

    fn post(&self, put: impl FnOnce(&mut Mailbox)) {
        let Ok(mut mail) = self.mailbox.lock() else {
            return;
        };
        put(&mut mail);
        if std::mem::replace(&mut mail.on_its_way, true) {
            return;
        }
        drop(mail);
        let mailbox = Arc::clone(&self.mailbox);
        self.update(move |ui| deliver(&mailbox, ui));
    }
}

fn deliver(mailbox: &Mutex<Mailbox>, ui: &AppWindow) {
    let Ok(mut mail) = mailbox.lock() else {
        return;
    };
    mail.on_its_way = false;
    let view = mail.view.take();
    let pictures = std::mem::take(&mut mail.pictures);
    drop(mail);
    SCREEN.with_borrow_mut(|screen| screen.receive(ui, view, pictures));
}

#[derive(Default)]
struct CallScreen {
    view: CallView,
    pictures: HashMap<Picture, Image>,
    in_call: bool,
    pinned_peer: Option<i32>,
    view_mode: u8,
    laid_out_for: (f32, f32),
    grid: Rc<VecModel<ParticipantTile>>,
    deck: Rc<VecModel<ParticipantTile>>,
}

pub(crate) fn attach(ui: &AppWindow) {
    SCREEN.with_borrow(|screen| {
        ui.set_grid_tiles(ModelRc::from(screen.grid.clone()));
        ui.set_deck_tiles(ModelRc::from(screen.deck.clone()));
    });
}

pub(crate) fn open(ui: &AppWindow, name: &str) {
    SCREEN.with_borrow_mut(|screen| {
        screen.forget();
        screen.in_call = true;
        screen.view.me.name = name.to_owned();
        screen.lay_out(ui);
    });
}

pub(crate) fn close(ui: &AppWindow) {
    SHOWN_CALL.store(0, Ordering::Release);
    SCREEN.with_borrow_mut(|screen| {
        screen.forget();
        sync_vec_model(&screen.grid, &[]);
        sync_vec_model(&screen.deck, &[]);
        ui.set_main_tile(ParticipantTile::default());
    });
}

pub(crate) fn follow_window_size(ui: &AppWindow) {
    SCREEN.with_borrow_mut(|screen| {
        let size = (ui.get_stage_width(), ui.get_stage_height());
        if screen.in_call && screen.laid_out_for != size {
            screen.lay_out(ui);
        }
    });
}

pub(crate) fn cycle_view_mode(ui: &AppWindow) {
    SCREEN.with_borrow_mut(|screen| {
        screen.view_mode = (screen.view_mode + 1) % 3;
        if screen.view_mode == 2 {
            screen.pinned_peer = None;
        }
        let label = match screen.view_mode {
            1 => "Speaker",
            2 => "Gallery",
            _ => "Auto",
        };
        ui.set_view_mode_label(label.into());
        screen.lay_out(ui);
    });
}

pub(crate) fn toggle_pin(ui: &AppWindow, peer_id: i32) {
    SCREEN.with_borrow_mut(|screen| {
        if screen.pinned_peer == Some(peer_id) {
            screen.pinned_peer = None;
        } else {
            screen.pinned_peer = Some(peer_id);
            screen.view_mode = 0;
            ui.set_view_mode_label("Auto".into());
        }
        screen.lay_out(ui);
    });
}

impl CallScreen {
    fn forget(&mut self) {
        self.view = CallView::default();
        self.pictures.clear();
        self.in_call = false;
        self.pinned_peer = None;
        self.view_mode = 0;
    }

    fn receive(
        &mut self,
        ui: &AppWindow,
        view: Option<CallView>,
        pictures: HashMap<Picture, SharedPixelBuffer<Rgba8Pixel>>,
    ) {
        if let Some(view) = view {
            ui.set_hosting(view.hosting);
            let presenter = view.presenter();
            if presenter != self.view.presenter() {
                ui.set_screen_zoom(1.0);
                if presenter.is_some() || self.pinned_peer == Some(SCREEN_TILE_PEER_ID) {
                    self.pinned_peer = None;
                }
            }
            self.view = view;
        }
        for (picture, pixels) in pictures {
            self.pictures.insert(picture, Image::from_rgba8(pixels));
        }
        let view = &self.view;
        self.pictures.retain(|picture, _| view.shows(*picture));
        self.lay_out(ui);
    }

    fn person_tile(
        &self,
        person: &PersonView,
        picture: Picture,
        is_local: bool,
    ) -> ParticipantTile {
        let frame = self
            .pictures
            .get(&picture)
            .filter(|_| person.cam_on)
            .cloned();
        ParticipantTile {
            peer_id: if is_local { 0 } else { i32::from(person.id) },
            cam_on: frame.is_some(),
            frame: frame.unwrap_or_default(),
            is_speaking: person.speaking && !person.muted,
            is_muted: person.muted,
            is_local,
            display_name: person.name.as_str().into(),
            initial: name_initial(&person.name, is_local).into(),
            avatar_tone: if is_local {
                0
            } else {
                i32::from(person.id) % 4
            },
            row_items: 1,
            ..ParticipantTile::default()
        }
    }

    fn remote_tile(&self, person: &PersonView) -> ParticipantTile {
        self.person_tile(person, Picture::Camera(person.id), false)
    }

    fn my_tile(&self) -> ParticipantTile {
        self.person_tile(&self.view.me, Picture::MyCamera, true)
    }

    fn screen_tile(&self, presenter: Presenter) -> ParticipantTile {
        let (person, picture, is_local) = match presenter {
            Presenter::Me => (&self.view.me, Picture::MyScreen, true),
            Presenter::Person(id) => (
                self.view.person(id).unwrap_or(&self.view.me),
                Picture::Screen(id),
                false,
            ),
        };
        let frame = self.pictures.get(&picture).cloned();
        ParticipantTile {
            peer_id: SCREEN_TILE_PEER_ID,
            cam_on: frame.is_some(),
            frame: frame.unwrap_or_default(),
            is_screen: true,
            audio_playing: person.screen_audio,
            is_local,
            display_name: person.name.as_str().into(),
            initial: "S".into(),
            row_items: 1,
            ..ParticipantTile::default()
        }
    }

    fn valid_pin(&self) -> Option<i32> {
        self.pinned_peer.filter(|&pinned| {
            pinned == 0
                || pinned == SCREEN_TILE_PEER_ID && self.view.presenter().is_some()
                || u16::try_from(pinned).is_ok_and(|id| self.view.person(id).is_some())
        })
    }

    fn show_stage(&self, ui: &AppWindow, main: ParticipantTile, deck: &[ParticipantTile]) {
        ui.set_stage_mode(true);
        ui.set_gallery_scrollable(false);
        ui.set_main_tile(main);
        sync_vec_model(&self.deck, deck);
        sync_vec_model(&self.grid, &[]);
    }

    fn lay_out(&mut self, ui: &AppWindow) {
        self.laid_out_for = (ui.get_stage_width(), ui.get_stage_height());
        self.pinned_peer = self.valid_pin();
        if let Some(presenter) = self.view.presenter() {
            self.lay_out_presentation(ui, presenter);
            return;
        }

        let total = 1 + self.view.people.len();
        let (stage_w, stage_h) = self.laid_out_for;
        let grid = match self.view_mode {
            1 => None,
            2 => Some(choose_equal_grid_forced(total, stage_w, stage_h)),
            _ if self.pinned_peer.is_some() => None,
            _ => choose_equal_grid(total, stage_w, stage_h).map(|(cols, rows)| (cols, rows, false)),
        };
        match grid {
            Some((cols, rows, scrollable)) => self.lay_out_grid(ui, cols, rows, scrollable),
            None => self.lay_out_stage(ui),
        }
    }

    fn lay_out_presentation(&self, ui: &AppWindow, presenter: Presenter) {
        let mut screen = self.screen_tile(presenter);
        let mut people: Vec<ParticipantTile> = Vec::with_capacity(2 + self.view.people.len());
        match presenter {
            Presenter::Me => {
                people.push(self.my_tile());
                people.extend(
                    self.view
                        .people
                        .iter()
                        .map(|person| self.remote_tile(person)),
                );
            }
            Presenter::Person(id) => {
                let (first, others): (Vec<_>, Vec<_>) =
                    self.view.people.iter().partition(|person| person.id == id);
                people.extend(first.into_iter().chain(others).map(|p| self.remote_tile(p)));
                people.push(self.my_tile());
            }
        }

        let pinned_person = self
            .pinned_peer
            .and_then(|pinned| people.iter().position(|tile| tile.peer_id == pinned));
        if let Some(position) = pinned_person {
            let mut main = people.remove(position);
            main.is_pinned = true;
            people.insert(0, screen);
            self.show_stage(ui, main, &people);
        } else {
            screen.is_pinned = self.pinned_peer == Some(SCREEN_TILE_PEER_ID);
            self.show_stage(ui, screen, &people);
        }
    }

    fn lay_out_grid(&self, ui: &AppWindow, cols: usize, rows: usize, scrollable: bool) {
        let mut tiles: Vec<ParticipantTile> = self
            .view
            .people
            .iter()
            .map(|person| self.remote_tile(person))
            .collect();
        tiles.push(self.my_tile());
        let total = tiles.len();
        for (index, tile) in tiles.iter_mut().enumerate() {
            let row = index / cols;
            tile.grid_col = (index % cols) as i32;
            tile.grid_row = row as i32;
            tile.row_items = if row + 1 == rows {
                total - row * cols
            } else {
                cols
            } as i32;
        }
        ui.set_stage_mode(false);
        ui.set_gallery_scrollable(scrollable);
        ui.set_grid_cols(cols as i32);
        ui.set_grid_rows(rows as i32);
        sync_vec_model(&self.grid, &tiles);
        sync_vec_model(&self.deck, &[]);
    }

    fn lay_out_stage(&self, ui: &AppWindow) {
        let people = &self.view.people;
        let on_stage = match self.pinned_peer {
            Some(pinned) => pinned,
            None => match people.as_slice() {
                [] => 0,
                [only] => i32::from(only.id),
                _ => i32::from(self.view.on_stage),
            },
        };
        let mut tiles: Vec<ParticipantTile> = people
            .iter()
            .map(|person| self.remote_tile(person))
            .collect();
        tiles.push(self.my_tile());
        for tile in &mut tiles {
            tile.is_active_stage = tile.peer_id == on_stage;
            tile.is_pinned = self.pinned_peer == Some(tile.peer_id);
        }
        let mut main = tiles
            .iter()
            .find(|tile| tile.peer_id == on_stage)
            .or(tiles.first())
            .cloned()
            .unwrap_or_default();
        main.is_active_stage = false;
        if people.is_empty() {
            tiles.clear();
        }
        self.show_stage(ui, main, &tiles);
    }
}

fn grid_cell(n: usize, cols: usize, stage_w: f32, stage_h: f32) -> Option<(f32, f32, f32)> {
    let rows = n.div_ceil(cols);
    let cw = (stage_w - GRID_GAP * (cols.saturating_sub(1) as f32)) / cols as f32;
    let ch = (stage_h - GRID_GAP * (rows.saturating_sub(1) as f32)) / rows as f32;
    if cw <= 0.0 || ch <= 0.0 {
        return None;
    }
    let fit_w = cw.min(ch * (16.0 / 9.0));
    let fit_h = fit_w * (9.0 / 16.0);
    Some((cw, ch, fit_w * fit_h))
}

fn choose_equal_grid_forced(n: usize, stage_w: f32, stage_h: f32) -> (usize, usize, bool) {
    if n <= 1 {
        return (1, 1, false);
    }
    if stage_w < 540.0 && n >= 3 {
        let cols = 2usize;
        let rows = n.div_ceil(cols);
        return (cols, rows, rows >= 3);
    }
    let mut best = (1usize, n, 0.0f32);
    for cols in 1..=n.min(4) {
        if let Some((_, _, area)) = grid_cell(n, cols, stage_w, stage_h)
            && area > best.2
        {
            best = (cols, n.div_ceil(cols), area);
        }
    }
    let (cols, rows, _) = best;
    let ch = (stage_h - GRID_GAP * (rows.saturating_sub(1) as f32)) / rows as f32;
    let scrollable = n > 9 || ch < 120.0;
    (cols, rows, scrollable)
}

fn choose_equal_grid(n: usize, stage_w: f32, stage_h: f32) -> Option<(usize, usize)> {
    if n <= 1 {
        return Some((1, 1));
    }
    let mut best: Option<(usize, usize, f32)> = None;
    for cols in 1..=n {
        let rows = n.div_ceil(cols);
        if let Some((_, _, area)) = grid_cell(n, cols, stage_w, stage_h)
            && best.is_none_or(|b| area > b.2)
        {
            best = Some((cols, rows, area));
        }
    }
    let (cols, rows, _) = best?;
    let (cw, ch, _) = grid_cell(n, cols, stage_w, stage_h)?;
    if n > 6 || (n >= 5 && (cw < 230.0 || ch < 145.0)) || n >= 3 && (cw < 175.0 || ch < 115.0) {
        None
    } else {
        Some((cols, rows))
    }
}

fn sync_vec_model(model: &Rc<VecModel<ParticipantTile>>, items: &[ParticipantTile]) {
    for (row, item) in items.iter().enumerate() {
        match model.row_data(row) {
            None => model.push(item.clone()),
            Some(shown) if shown != *item => model.set_row_data(row, item.clone()),
            Some(_) => {}
        }
    }
    while model.row_count() > items.len() {
        model.remove(model.row_count() - 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(id: u16) -> PersonView {
        PersonView {
            id,
            name: format!("P{id}"),
            ..PersonView::default()
        }
    }

    fn frame(level: u8) -> SharedPixelBuffer<Rgba8Pixel> {
        let mut pixels = SharedPixelBuffer::new(2, 2);
        pixels.make_mut_bytes().fill(level);
        pixels
    }

    fn with_picture(view: CallView, picture: Picture) -> CallScreen {
        CallScreen {
            view,
            pictures: HashMap::from([(picture, Image::from_rgba8(frame(9)))]),
            ..CallScreen::default()
        }
    }

    #[test]
    fn a_picture_is_shown_only_while_its_camera_is_on() {
        let mut view = CallView {
            hosting: false,
            people: vec![person(7), person(9)],
            ..CallView::default()
        };
        assert!(!view.shows(Picture::Camera(7)));
        view.people[0].cam_on = true;
        assert!(view.shows(Picture::Camera(7)));
        assert!(!view.shows(Picture::Camera(9)));
        assert!(!view.shows(Picture::Screen(7)));
        assert!(!view.shows(Picture::MyCamera));

        let mut screen = with_picture(view, Picture::Camera(7));
        assert!(screen.remote_tile(&screen.view.people[0]).cam_on);
        screen.view.people[0].cam_on = false;
        assert!(!screen.remote_tile(&screen.view.people[0]).cam_on);
    }

    #[test]
    fn my_own_screen_comes_before_someone_elses() {
        let mut view = CallView {
            hosting: false,
            people: vec![person(7), person(9)],
            ..CallView::default()
        };
        assert_eq!(view.presenter(), None);
        view.people[1].screen_on = true;
        assert_eq!(view.presenter(), Some(Presenter::Person(9)));
        view.me.screen_on = true;
        assert_eq!(view.presenter(), Some(Presenter::Me));
    }

    #[test]
    fn a_pin_ends_when_its_person_or_screen_is_gone() {
        let mut screen = with_picture(CallView::default(), Picture::MyCamera);
        screen.view.people.push(person(7));
        for (pin, valid) in [
            (0, true),
            (7, true),
            (8, false),
            (SCREEN_TILE_PEER_ID, false),
        ] {
            screen.pinned_peer = Some(pin);
            assert_eq!(screen.valid_pin().is_some(), valid, "{pin}");
        }
        screen.view.people[0].screen_on = true;
        screen.pinned_peer = Some(SCREEN_TILE_PEER_ID);
        assert!(screen.valid_pin().is_some());
    }

    #[test]
    fn only_tiles_that_changed_are_drawn_again() {
        let model = Rc::new(VecModel::<ParticipantTile>::default());
        let tile = |id: i32| ParticipantTile {
            peer_id: id,
            ..ParticipantTile::default()
        };
        sync_vec_model(&model, &[tile(1), tile(2), tile(3)]);
        assert_eq!(model.row_count(), 3);
        sync_vec_model(&model, &[tile(1), tile(5)]);
        assert_eq!(model.row_count(), 2);
        assert_eq!(model.row_data(1).unwrap().peer_id, 5);
        sync_vec_model(&model, &[]);
        assert_eq!(model.row_count(), 0);
    }

    #[test]
    fn two_people_share_a_phone_screen_and_a_wide_window() {
        assert_eq!(choose_equal_grid(2, 393.0, 700.0), Some((1, 2)));
        assert_eq!(choose_equal_grid(2, 1_600.0, 800.0), Some((2, 1)));
        assert_eq!(choose_equal_grid(1, 300.0, 300.0), Some((1, 1)));
        assert_eq!(choose_equal_grid(8, 1_600.0, 800.0), None);
        assert_eq!(choose_equal_grid_forced(5, 400.0, 800.0), (2, 3, true));
    }
}
