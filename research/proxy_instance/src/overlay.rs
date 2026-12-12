use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::window::{
    CompositeAlphaMode, PrimaryWindow, RawHandleWrapper, WindowResolution, WindowWrapper,
};
use raw_window_handle::{
    DisplayHandle, HandleError, HasDisplayHandle, HasWindowHandle, RawDisplayHandle,
    RawWindowHandle, WaylandDisplayHandle, WaylandWindowHandle, WindowHandle,
};
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::{Mutex, mpsc};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_region::WlRegion;
use wayland_client::protocol::wl_registry;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, delegate_noop};
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_shell_v1::{self, ZwlrLayerShellV1};
use wayland_protocols_wlr::layer_shell::v1::client::zwlr_layer_surface_v1::{
    self, Anchor, KeyboardInteractivity, ZwlrLayerSurfaceV1,
};

enum Event {
    Configure(u32, u32),
    Closed,
}

struct State(mpsc::Sender<Event>);

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
impl Dispatch<ZwlrLayerSurfaceV1, ()> for State {
    fn event(
        state: &mut Self,
        layer: &ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_layer_surface_v1::Event::Configure {
                serial,
                width,
                height,
            } => {
                layer.ack_configure(serial);
                let _ = state.0.send(Event::Configure(width, height));
            }
            zwlr_layer_surface_v1::Event::Closed => {
                let _ = state.0.send(Event::Closed);
            }
            _ => {}
        }
    }
}
delegate_noop!(State: ignore WlCompositor);
delegate_noop!(State: ignore WlSurface);
delegate_noop!(State: ignore WlRegion);
delegate_noop!(State: ignore ZwlrLayerShellV1);

struct WaylandWindow {
    connection: Connection,
    surface:    WlSurface,
    _layer:     ZwlrLayerSurfaceV1,
}

impl HasWindowHandle for WaylandWindow {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        let ptr = NonNull::new(self.surface.id().as_ptr() as *mut c_void)
            .ok_or(HandleError::Unavailable)?;
        let raw = RawWindowHandle::Wayland(WaylandWindowHandle::new(ptr));
        Ok(unsafe { WindowHandle::borrow_raw(raw) })
    }
}

impl HasDisplayHandle for WaylandWindow {
    fn display_handle(&self) -> Result<DisplayHandle<'_>, HandleError> {
        let ptr = NonNull::new(self.connection.display().id().as_ptr() as *mut c_void)
            .ok_or(HandleError::Unavailable)?;
        let raw = RawDisplayHandle::Wayland(WaylandDisplayHandle::new(ptr));
        Ok(unsafe { DisplayHandle::borrow_raw(raw) })
    }
}

#[derive(Resource)]
struct OverlayWindowEvents(Mutex<mpsc::Receiver<Event>>);

pub struct OverlayPlugin;

impl Plugin for OverlayPlugin {
    fn build(&self, app: &mut App) {
        let connection = Connection::connect_to_env().unwrap();

        let (global_list, mut event_queue) = registry_queue_init::<State>(&connection).unwrap();
        let qh = event_queue.handle();

        let compositor: WlCompositor = global_list.bind(&qh, 4..=6, ()).unwrap();
        let shell: ZwlrLayerShellV1 = global_list.bind(&qh, 1..=4, ()).unwrap();

        let surface = compositor.create_surface(&qh, ());
        let layer = shell.get_layer_surface(
            &surface,
            None,
            zwlr_layer_shell_v1::Layer::Overlay,
            "bevy".into(),
            &qh,
            (),
        );
        layer.set_size(0, 0);
        layer.set_anchor(Anchor::Top | Anchor::Bottom | Anchor::Left | Anchor::Right);
        layer.set_exclusive_zone(-1);
        layer.set_keyboard_interactivity(KeyboardInteractivity::None);

        let empty = compositor.create_region(&qh, ());
        surface.set_input_region(Some(&empty));
        empty.destroy();
        surface.commit();

        let (event_tx, event_rx) = mpsc::channel();
        let mut state = State(event_tx);

        let (width, height) = loop {
            event_queue.blocking_dispatch(&mut state).unwrap();
            match event_rx.try_recv() {
                Ok(Event::Configure(w, h)) if w > 0 && h > 0 => break (w, h),
                Ok(Event::Closed) => panic!(),
                _ => {}
            }
        };

        std::thread::spawn(move || {
            while event_queue.blocking_dispatch(&mut state).is_ok() {}
            let _ = state.0.send(Event::Closed);
        });

        app.insert_resource(OverlayWindowEvents(Mutex::new(event_rx)))
            .add_systems(Update, update_overlay_window);
        app.world_mut().spawn((
            Window {
                resolution: WindowResolution::new(width, height),
                transparent: true,
                composite_alpha_mode: CompositeAlphaMode::PreMultiplied,
                ..default()
            },
            PrimaryWindow,
            RawHandleWrapper::new(&WindowWrapper::new(WaylandWindow {
                connection,
                surface,
                _layer: layer,
            }))
            .unwrap(),
        ));
    }
}

fn update_overlay_window(
    events: Res<OverlayWindowEvents>,
    mut window: Single<&mut Window, With<PrimaryWindow>>,
    mut exit: MessageWriter<AppExit>,
) {
    let Ok(rx) = events.0.lock() else { return };
    while let Ok(event) = rx.try_recv() {
        match event {
            Event::Configure(w, h) if w > 0 && h > 0 => {
                window.resolution = WindowResolution::new(w, h)
            }
            Event::Closed => {
                exit.write(AppExit::Success);
            }
            _ => {}
        }
    }
}
