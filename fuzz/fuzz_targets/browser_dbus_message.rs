#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= 64 * 1024 {
        #[cfg(unix)]
        let message = zbus::Message::from_parts(bytes.to_vec(), &mut Vec::new());
        #[cfg(not(unix))]
        let message = zbus::Message::from_parts(bytes.to_vec());
        if let Ok(message) = message {
            let _ = message.header();
            let _ = message.body().deserialize::<String>();
            let _ = message.body().deserialize::<u32>();
            let _ = message.body().deserialize::<(zbus::OwnedObjectPath, String, Vec<u8>)>();
        }
    }
});
