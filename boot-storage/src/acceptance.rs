use super::BootStorage;
use mochi_user_platform::{
    block,
    domain::{Connection, Failure},
};
use std::sync::mpsc;

impl BootStorage {
    /// A temporary manager relinquishes its registration by exiting. The next
    /// manager must adopt the same live provider without spawning another one.
    pub fn check_handoff(&self) {
        let [system, data, registration, _, _] = self.ports;
        let raw = Connection::connect(system).unwrap();
        let system = block::Device::open(system, true).unwrap();
        let data = block::Device::open(data, false).unwrap();
        let mut first = vec![0; block::MAX_BYTES];
        system.read(0, &mut first).unwrap();
        assert!(system.write(0, &[0; block::SECTOR]).is_err());

        // Bypass the client-side read-only check to exercise the server as well.
        let mut sector = [0; block::SECTOR];
        sector.copy_from_slice(&first[..block::SECTOR]);
        assert!(matches!(
            raw.exchange(block::WRITE, 0, &mut sector),
            Err(Failure::Rejected(_))
        ));

        for expected in [Err(Failure::Unknown), Ok(2)] {
            let (ready, started) = mpsc::sync_channel(0);
            let (done, finish) = mpsc::sync_channel(0);
            let manager = std::thread::spawn(move || {
                let link = Connection::connect(registration).unwrap();
                let owner = link.generation();
                assert_eq!(link.exchange(block::RESERVE, owner, &mut []), Ok(1));
                ready.send(()).unwrap();
                finish.recv().unwrap();
                assert_eq!(link.exchange(block::COMMIT, owner, &mut []), expected);
                assert_eq!(link.exchange(block::QUERY, owner, &mut []), Ok(2));
            });
            started.recv().unwrap();
            let other = Connection::connect(registration).unwrap();
            assert!(matches!(
                other.exchange(block::RESERVE, other.generation(), &mut []),
                Err(Failure::Rejected(_))
            ));
            let mut sector = [0; block::SECTOR];
            let last = data.sectors() - 1;
            data.read(last, &mut sector).unwrap();
            let original = sector;
            // The acceptance image is disposable and Data is still unmounted.
            data.write(last, &original).unwrap();
            data.flush().unwrap();
            sector.fill(0);
            data.read(last, &mut sector).unwrap();
            assert_eq!(sector, original);
            done.send(()).unwrap();
            let mut second = vec![0; block::MAX_BYTES];
            system.read(0, &mut second).unwrap();
            assert!(first == second);
            manager.join().unwrap();
        }
    }
}
