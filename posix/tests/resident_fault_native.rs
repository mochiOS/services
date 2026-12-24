#![cfg(target_arch = "x86_64")]

use mnu_abi::status::Error;
use resident::Fault;
use task::{MemoryRegion, Process};

#[path = "../../../core/src/syscall/process/resident.rs"]
mod resident;

#[macro_export]
macro_rules! debug {
    ($($args:tt)*) => {};
}

#[derive(Debug, PartialEq)]
enum MemoryFault {
    Unmapped,
    AccessDenied,
    Operation(u64),
}

impl From<Error> for MemoryFault {
    fn from(error: Error) -> Self {
        Self::Operation(error.into_raw())
    }
}

impl From<u64> for MemoryFault {
    fn from(error: u64) -> Self {
        Self::Operation(error)
    }
}

// ページ表への操作と共有元の変更記録を観測する。例外の処理には本体を使う。
mod task {
    use std::cell::Cell;

    #[derive(Default)]
    pub struct MemoryRegion {
        pub read: bool,
        pub write: bool,
        pub execute: bool,
        pub shared: bool,
        pub dirty: Vec<u64>,
        pub backing_dirty: Cell<Option<u64>>,
    }

    impl MemoryRegion {
        pub fn start(&self) -> u64 {
            0x1000
        }
        pub fn allows_read_at(&self, _: u64) -> bool {
            self.read
        }
        pub fn allows_write_at(&self, _: u64) -> bool {
            self.write
        }
        pub fn allows_execute_at(&self, _: u64) -> bool {
            self.execute
        }
        pub fn is_shared(&self) -> bool {
            self.shared
        }
        pub fn private_write_window(&self, _: u64) -> u64 {
            4
        }
        pub fn private_read_window(&self, _: u64) -> u64 {
            3
        }
        pub fn shared_write_window(&self, _: u64) -> u64 {
            2
        }
        pub fn backing(&self) -> &Self {
            self
        }
        pub fn file_object(&self) -> Option<&Self> {
            self.shared.then_some(self)
        }
        pub fn ram_backing(&self) -> Option<&Self> {
            Some(self)
        }
        pub fn file_offset(&self) -> u64 {
            0x4000
        }

        pub fn mark_page_dirty(&self, index: u64) -> Result<(), u64> {
            self.backing_dirty.set(Some(index));
            Ok(())
        }

        pub fn mark_dirty_page(&mut self, index: u64) {
            self.dirty.push(index);
        }
    }

    pub struct Process(pub MemoryRegion);

    impl Process {
        pub fn find_memory_region_mut(&mut self, address: u64) -> Option<&mut MemoryRegion> {
            (address >= self.0.start()).then_some(&mut self.0)
        }
    }
}

mod mem {
    pub mod paging {
        use crate::MemoryRegion;

        #[derive(Default)]
        pub struct TableEdit<'a> {
            pub table: u64,
            pub installed: u64,
            pub request: Option<(u64, u64, bool, Option<u64>)>,
            pub marker: std::marker::PhantomData<&'a ()>,
        }

        impl TableEdit<'_> {
            pub fn table(&self) -> u64 {
                self.table
            }

            pub fn try_ram_run(
                &mut self,
                page: u64,
                count: u64,
                write: bool,
                backing: Option<(&MemoryRegion, u64)>,
            ) -> Result<u64, ()> {
                self.request = Some((page, count, write, backing.map(|(_, index)| index)));
                Ok(self.installed)
            }
        }

        pub fn is_user_range_mapped_in_table(table: u64, _: u64, _: u64) -> bool {
            table != 0
        }

        pub fn protect_range_in_table(
            table: u64,
            page: u64,
            len: u64,
            read: bool,
            write: bool,
            execute: bool,
        ) -> Result<(), ()> {
            assert_eq!(
                (page, len, read, write, execute),
                (0x3000, 4096, true, true, false)
            );
            (table == 1).then_some(()).ok_or(())
        }
    }
}

use mem::paging::TableEdit;

fn fault() -> Fault {
    Fault {
        address: 0x3123,
        write: true,
        execute: false,
        was_not_present: true,
    }
}

fn process() -> Process {
    Process(MemoryRegion {
        read: true,
        write: true,
        ..Default::default()
    })
}

#[test]
fn denied_access_never_populates_ram() {
    let mut edit = TableEdit {
        installed: 1,
        ..Default::default()
    };
    let mut process = process();
    process.0.write = false;
    assert_eq!(
        fault().resolve(&mut process, &mut edit),
        Err(MemoryFault::AccessDenied)
    );

    let execute = Fault {
        execute: true,
        write: false,
        ..fault()
    };
    assert_eq!(
        execute.resolve(&mut process, &mut edit),
        Err(MemoryFault::AccessDenied)
    );

    process.0.read = false;
    let read = Fault {
        write: false,
        ..fault()
    };
    assert_eq!(
        read.resolve(&mut process, &mut edit),
        Err(MemoryFault::AccessDenied)
    );
    assert!(edit.request.is_none());
    assert!(process.0.dirty.is_empty());
}

#[test]
fn private_write_marks_only_installed_pages() {
    let mut edit = TableEdit {
        installed: 2,
        ..Default::default()
    };
    let mut process = process();
    assert_eq!(fault().resolve(&mut process, &mut edit), Ok(true));
    assert_eq!(edit.request, Some((0x3000, 4, true, None)));
    assert_eq!(process.0.dirty, [2, 3]);
}

#[test]
fn shared_write_keeps_file_and_region_offsets_distinct() {
    let mut edit = TableEdit {
        installed: 1,
        ..Default::default()
    };
    let mut process = process();
    process.0.shared = true;
    assert_eq!(fault().resolve(&mut process, &mut edit), Ok(true));
    assert_eq!(edit.request, Some((0x3000, 2, true, Some(6))));
    assert_eq!(process.0.dirty, [2]);
}

#[test]
fn failed_upgrade_does_not_publish_a_dirty_mapping() {
    let mut process = process();
    process.0.shared = true;
    let mut edit = TableEdit {
        table: 2,
        ..Default::default()
    };
    let write = Fault {
        was_not_present: false,
        ..fault()
    };

    assert_eq!(
        write.resolve(&mut process, &mut edit),
        Err(Error::ResourceUnavailable.into())
    );
    assert_eq!(process.0.backing_dirty.get(), Some(6));
    assert!(process.0.dirty.is_empty());

    edit.table = 1;
    assert_eq!(write.resolve(&mut process, &mut edit), Ok(true));
    assert_eq!(process.0.dirty, [2]);
    assert!(edit.request.is_none());
}

#[test]
fn mapped_read_retries_only_after_a_missing_page_fault() {
    let mut process = process();
    let mut edit = TableEdit::default();
    let mut read = Fault {
        write: false,
        ..fault()
    };
    assert_eq!(read.resolve(&mut process, &mut edit), Ok(false));

    edit.table = 1;
    assert_eq!(read.resolve(&mut process, &mut edit), Ok(true));
    read.was_not_present = false;
    assert_eq!(
        read.resolve(&mut process, &mut edit),
        Err(Error::InvalidArgument.into())
    );
    assert!(process.0.dirty.is_empty());
}
