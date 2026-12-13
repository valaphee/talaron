use std::collections::HashMap;
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use bevy::app::ScheduleRunnerPlugin;
use bevy::prelude::*;
use bevy::window::ExitCondition;

use crate::proxy::Event;
use crate::proxy::server::EntityOperation;

mod proxy;
mod window;

fn main() {
    let (event_tx, event_rx) = mpsc::channel();

    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(proxy::proxy(event_tx));
    });

    App::new()
        .add_plugins((
            DefaultPlugins.set(WindowPlugin {
                primary_window: None,
                exit_condition: ExitCondition::DontExit,
                ..default()
            }),
            window::WindowPlugin,
            ScheduleRunnerPlugin::run_loop(Duration::from_millis(16)),
        ))
        .insert_resource(ClearColor(Color::NONE))
        .insert_resource(ProxyEvents(Mutex::new(event_rx)))
        .add_systems(Startup, setup)
        .add_systems(PreUpdate, process_proxy_events)
        .run();
}

#[derive(Resource)]
struct ProxyEvents(Mutex<mpsc::Receiver<proxy::Event>>);

fn process_proxy_events(
    mut commands: Commands,
    events: Res<ProxyEvents>,
    mut entities: Local<HashMap<u32, Entity>>,
    mut exit: MessageWriter<AppExit>,
) {
    let Ok(rx) = events.0.lock() else { return };
    while let Ok(event) = rx.try_recv() {
        match event {
            Event::Client(_packet) => {}
            Event::Server(packet) => {
                for entity in packet.entities {
                    if let Some((_data, _)) = entity._2 {}

                    match entity._3 {
                        EntityOperation::None => {}
                        EntityOperation::Create((_data, _)) => {
                            entities
                                .entry(entity.id)
                                .or_insert_with(|| commands.spawn(EntityId(entity.id)).id());
                        }
                        EntityOperation::Update((_data, _)) => {
                            let Some(&entity) = entities.get(&entity.id) else {
                                continue;
                            };
                        }
                        EntityOperation::Destroy => {
                            let Some(entity) = entities.remove(&entity.id) else {
                                continue;
                            };

                            commands.entity(entity).try_despawn();
                        }
                    }
                }
            }
            Event::Closed => {
                exit.write(AppExit::Success);
            }
        }
    }
}

#[derive(Component)]
struct EntityId(u32);

fn setup(mut commands: Commands) {
    commands.spawn(Camera3d::default());
}
