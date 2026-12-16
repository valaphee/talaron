use std::collections::HashMap;
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use bevy::app::ScheduleRunnerPlugin;
use bevy::prelude::*;
use bevy::window::ExitCondition;
use bitstream_io::{BitReader, LittleEndian};

use crate::proxy::Event;
use crate::proxy::server::{
    EntityOperation, read_entity_create, read_entity_update, read_movement,
};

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

fn setup(mut commands: Commands) {
    commands.spawn(Camera3d::default());
}

#[derive(Component)]
struct EntityId(u32);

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
            Event::Client(packet) => {}
            Event::Server(packet) => {
                for entity in packet.entities {
                    let mut entity_commands =
                        match entity.operation {
                            EntityOperation::None => {
                                let Some(&entity) = entities.get(&entity.id) else {
                                    continue;
                                };

                                commands.entity(entity)
                            }
                            EntityOperation::Create((buf, _)) => {
                                if let Some(entity) = entities.remove(&entity.id) {
                                    commands.entity(entity).despawn();
                                };

                                let mut entity_commands = commands.spawn(EntityId(entity.id));
                                entities.insert(entity.id, entity_commands.id());

                                if let Ok(()) = read_entity_create(
                                    &mut BitReader::<_, LittleEndian>::new(&buf[..]),
                                ) {}

                                entity_commands
                            }
                            EntityOperation::Update((buf, _)) => {
                                let Some(&entity) = entities.get(&entity.id) else {
                                    continue;
                                };

                                let mut entity_commands = commands.entity(entity);

                                if let Ok(()) = read_entity_update(
                                    &mut BitReader::<_, LittleEndian>::new(&buf[..]),
                                ) {}

                                entity_commands
                            }
                            EntityOperation::Delete => {
                                if let Some(entity) = entities.remove(&entity.id) {
                                    commands.entity(entity).try_despawn();
                                };

                                continue;
                            }
                        };

                    if let Some((buf, _)) = entity.movement {
                        if let Ok(movement) =
                            read_movement(&mut BitReader::<_, LittleEndian>::new(&buf[..]))
                        {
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
