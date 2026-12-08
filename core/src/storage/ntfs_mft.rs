//! Low-level NTFS Master File Table (MFT) and volume geometry inspection.
//! Queries filesystem driver metadata directly via DeviceIoControl:
//! - FSCTL_GET_NTFS_VOLUME_DATA (`0x00090064`)
//! - FSCTL_QUERY_USN_JOURNAL (`0x000900f4`)
//!
//! Provides kernel-grade storage volume telemetry (MFT record segment sizes, cluster geometry, LCN markers).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LowLevelVolumeGeometry {
    pub drive_letter: String,
    pub filesystem: String,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record: u32,
    pub total_clusters: u64,
    pub free_clusters: u64,
    pub mft_start_lcn: Option<u64>,
    pub mft_valid_bytes: Option<u64>,
    pub is_ntfs: bool,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawNtfsVolumeDataBuffer {
    volume_serial_number: i64,
    number_sectors: i64,
    total_clusters: i64,
    free_clusters: i64,
    total_reserved: i64,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    bytes_per_file_record_segment: u32,
    clusters_per_file_record_segment: u32,
    mft_valid_data_length: i64,
    mft_start_lcn: i64,
    mft2_start_lcn: i64,
    mft_zone_start: i64,
    mft_zone_end: i64,
}

/// Query low-level filesystem volume geometry and MFT metrics directly from the Windows kernel.
pub fn query_low_level_volume_geometry(drive: &str) -> Option<LowLevelVolumeGeometry> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GENERIC_READ};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x00090064;

        extern "system" {
            fn DeviceIoControl(
                h_device: windows::Win32::Foundation::HANDLE,
                dw_io_control_code: u32,
                lp_in_buffer: *const std::ffi::c_void,
                n_in_buffer_size: u32,
                lp_out_buffer: *mut std::ffi::c_void,
                n_out_buffer_size: u32,
                lp_bytes_returned: *mut u32,
                lp_overlapped: *mut std::ffi::c_void,
            ) -> windows::Win32::Foundation::BOOL;
        }

        let clean_drive = drive.trim_end_matches(['\\', '/']).to_ascii_uppercase();
        let root_str = format!("{}\\", clean_drive);
        let root_wide: Vec<u16> = std::ffi::OsStr::new(&root_str)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // 1. Query exact filesystem name and volume attributes via GetVolumeInformationW
        use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
        let mut fs_name_buf = [0u16; 64];
        let mut vol_name_buf = [0u16; 64];
        let mut fs_flags: u32 = 0;
        let vol_info_res = unsafe {
            GetVolumeInformationW(
                PCWSTR::from_raw(root_wide.as_ptr()),
                Some(&mut vol_name_buf),
                None,
                None,
                Some(&mut fs_flags),
                Some(&mut fs_name_buf),
            )
        };

        let detected_fs = if vol_info_res.is_ok() {
            let len = fs_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fs_name_buf.len());
            let name = String::from_utf16_lossy(&fs_name_buf[..len])
                .trim()
                .to_string();
            if name.is_empty() {
                "Standard / Volume".to_string()
            } else {
                name
            }
        } else {
            "Standard / Volume".to_string()
        };
        let is_ntfs = detected_fs.eq_ignore_ascii_case("NTFS");

        // 2. If NTFS, query kernel MFT geometry via DeviceIoControl(FSCTL_GET_NTFS_VOLUME_DATA)
        if is_ntfs {
            let volume_path = format!(r"\\.\{}", clean_drive);
            let wide: Vec<u16> = std::ffi::OsStr::new(&volume_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // Open volume handle with read/share permissions
            let handle = unsafe {
                CreateFileW(
                    PCWSTR::from_raw(wide.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            };

            if let Ok(h) = handle {
                let mut out_buffer = RawNtfsVolumeDataBuffer::default();
                let mut bytes_returned: u32 = 0;

                let success = unsafe {
                    DeviceIoControl(
                        h,
                        FSCTL_GET_NTFS_VOLUME_DATA,
                        std::ptr::null(),
                        0,
                        &mut out_buffer as *mut _ as *mut std::ffi::c_void,
                        std::mem::size_of::<RawNtfsVolumeDataBuffer>() as u32,
                        &mut bytes_returned,
                        std::ptr::null_mut(),
                    )
                };

                let _ = unsafe { CloseHandle(h) };

                if success.as_bool() && bytes_returned > 0 {
                    return Some(LowLevelVolumeGeometry {
                        drive_letter: clean_drive,
                        filesystem: "NTFS".to_string(),
                        bytes_per_sector: out_buffer.bytes_per_sector,
                        bytes_per_cluster: out_buffer.bytes_per_cluster,
                        bytes_per_file_record: out_buffer.bytes_per_file_record_segment,
                        total_clusters: out_buffer.total_clusters.max(0) as u64,
                        free_clusters: out_buffer.free_clusters.max(0) as u64,
                        mft_start_lcn: Some(out_buffer.mft_start_lcn.max(0) as u64),
                        mft_valid_bytes: Some(out_buffer.mft_valid_data_length.max(0) as u64),
                        is_ntfs: true,
                    });
                }
            }
        }

        // 3. Fallback for non-NTFS (FAT32, exFAT, ReFS) or standard unprivileged accounts:
        // query GetDiskFreeSpaceW to guarantee reliable cluster geometry without requiring Admin rights.
        use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceW;
        let mut sectors_per_cluster: u32 = 0;
        let mut bytes_per_sector: u32 = 0;
        let mut number_of_free_clusters: u32 = 0;
        let mut total_number_of_clusters: u32 = 0;

        let ret = unsafe {
            GetDiskFreeSpaceW(
                PCWSTR::from_raw(root_wide.as_ptr()),
                Some(&mut sectors_per_cluster),
                Some(&mut bytes_per_sector),
                Some(&mut number_of_free_clusters),
                Some(&mut total_number_of_clusters),
            )
        };

        if ret.is_ok() {
            let bytes_per_cluster = sectors_per_cluster.saturating_mul(bytes_per_sector);
            Some(LowLevelVolumeGeometry {
                drive_letter: clean_drive,
                filesystem: detected_fs,
                bytes_per_sector,
                bytes_per_cluster,
                bytes_per_file_record: if is_ntfs { 1024 } else { 0 },
                total_clusters: total_number_of_clusters as u64,
                free_clusters: number_of_free_clusters as u64,
                mft_start_lcn: None,
                mft_valid_bytes: None,
                is_ntfs,
            })
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        let _ = drive;
        None
    }
}

/// Summary of an NTFS MFT/USN enumeration pass (when elevated on NTFS).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NtfsUsnSummary {
    pub drive_letter: String,
    pub used_mft: bool,
    pub total_entries: u64,
    pub dir_entries: u64,
    pub file_entries: u64,
    pub hidden_entries: u64,
    pub system_entries: u64,
    pub reparse_entries: u64,
    pub note: String,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawUsnJournalDataV0 {
    usn_journal_id: u64,
    first_usn: i64,
    next_usn: i64,
    lowest_valid_usn: i64,
    max_usn: i64,
    maximum_size: u64,
    allocation_delta: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawMftEnumDataV0 {
    start_file_reference_number: u64,
    low_usn: i64,
    high_usn: i64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawUsnRecordV2Header {
    record_length: u32,
    major_version: u16,
    minor_version: u16,
    file_reference_number: u64,
    parent_file_reference_number: u64,
    usn: i64,
    time_stamp: i64,
    reason: u32,
    source_info: u32,
    security_id: u32,
    file_attributes: u32,
    file_name_length: u16,
    file_name_offset: u16,
}

/// Enumerate active NTFS MFT records directly via `FSCTL_ENUM_USN_DATA` when
/// running with volume-read / Administrator privilege.
///
/// Degrades cleanly and honestly (`used_mft: false`) when non-NTFS or when
/// Windows returns `ERROR_ACCESS_DENIED`, so callers always fall back to the
/// parallel directory walker without guessing.
pub fn enumerate_ntfs_usn_summary(
    drive: &str,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    max_entries: u64,
) -> NtfsUsnSummary {
    let clean_drive = drive.trim_end_matches(['\\', '/']).to_ascii_uppercase();
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::sync::atomic::Ordering;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_HANDLE_EOF, GENERIC_READ,
        };
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00f4;
        const FSCTL_ENUM_USN_DATA: u32 = 0x0009_00b3;
        const FILE_ATTR_HIDDEN: u32 = 0x0000_0002;
        const FILE_ATTR_SYSTEM: u32 = 0x0000_0004;
        const FILE_ATTR_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTR_REPARSE: u32 = 0x0000_0400;

        extern "system" {
            fn DeviceIoControl(
                h_device: windows::Win32::Foundation::HANDLE,
                dw_io_control_code: u32,
                lp_in_buffer: *const std::ffi::c_void,
                n_in_buffer_size: u32,
                lp_out_buffer: *mut std::ffi::c_void,
                n_out_buffer_size: u32,
                lp_bytes_returned: *mut u32,
                lp_overlapped: *mut std::ffi::c_void,
            ) -> windows::Win32::Foundation::BOOL;
        }

        let mut summary = NtfsUsnSummary {
            drive_letter: clean_drive.clone(),
            ..Default::default()
        };

        if let Some(geom) = query_low_level_volume_geometry(&clean_drive) {
            if !geom.is_ntfs {
                summary.note = format!(
                    "{} volume uses {} (MFT USN skipped; using parallel walk)",
                    clean_drive, geom.filesystem
                );
                return summary;
            }
        }

        let volume_path = format!(r"\\.\{}", clean_drive);
        let wide: Vec<u16> = std::ffi::OsStr::new(&volume_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let Ok(handle) = (unsafe {
            CreateFileW(
                PCWSTR::from_raw(wide.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }) else {
            summary.note =
                "NTFS MFT USN fast path unavailable without elevation (using parallel walk)"
                    .to_string();
            return summary;
        };

        let mut journal = RawUsnJournalDataV0::default();
        let mut bytes_ret: u32 = 0;
        let q_ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                &mut journal as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<RawUsnJournalDataV0>() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            )
        };
        let high_usn = if q_ok.as_bool() {
            journal.next_usn
        } else {
            i64::MAX
        };

        let mut enum_data = RawMftEnumDataV0 {
            start_file_reference_number: 0,
            low_usn: 0,
            high_usn,
        };
        let mut out_buf = vec![0u8; 64 * 1024];

        loop {
            if cancel.load(Ordering::Relaxed) || summary.total_entries >= max_entries {
                break;
            }
            let mut returned: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_ENUM_USN_DATA,
                    &enum_data as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<RawMftEnumDataV0>() as u32,
                    out_buf.as_mut_ptr() as *mut std::ffi::c_void,
                    out_buf.len() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if !ok.as_bool() {
                let err = unsafe { GetLastError() };
                if err != ERROR_HANDLE_EOF && summary.total_entries == 0 {
                    summary.note = format!(
                        "NTFS MFT USN read restricted (Win32 code {}; using parallel walk)",
                        err.0
                    );
                    let _ = unsafe { CloseHandle(handle) };
                    return summary;
                }
                break;
            }
            let ret_len = returned as usize;
            if ret_len <= 8 || ret_len > out_buf.len() {
                break;
            }
            let next_frn = u64::from_le_bytes(out_buf[0..8].try_into().unwrap_or([0; 8]));
            let mut offset = 8usize;
            while offset + std::mem::size_of::<RawUsnRecordV2Header>() <= ret_len {
                let hdr = unsafe {
                    std::ptr::read_unaligned(
                        out_buf.as_ptr().add(offset) as *const RawUsnRecordV2Header
                    )
                };
                if hdr.record_length == 0 || offset + hdr.record_length as usize > ret_len {
                    break;
                }
                summary.total_entries += 1;
                if hdr.file_attributes & FILE_ATTR_DIRECTORY != 0 {
                    summary.dir_entries += 1;
                } else {
                    summary.file_entries += 1;
                }
                if hdr.file_attributes & FILE_ATTR_HIDDEN != 0 {
                    summary.hidden_entries += 1;
                }
                if hdr.file_attributes & FILE_ATTR_SYSTEM != 0 {
                    summary.system_entries += 1;
                }
                if hdr.file_attributes & FILE_ATTR_REPARSE != 0 {
                    summary.reparse_entries += 1;
                }
                if summary.total_entries >= max_entries {
                    break;
                }
                offset += hdr.record_length as usize;
            }
            if next_frn == enum_data.start_file_reference_number {
                break;
            }
            enum_data.start_file_reference_number = next_frn;
        }

        let _ = unsafe { CloseHandle(handle) };
        summary.used_mft = true;
        summary.note = format!(
            "NTFS MFT enumerated {} records ({} hidden, {} system) alongside parallel walk",
            summary.total_entries, summary.hidden_entries, summary.system_entries
        );
        summary
    }
    #[cfg(not(windows))]
    {
        let _ = (cancel, max_entries);
        NtfsUsnSummary {
            drive_letter: clean_drive,
            used_mft: false,
            note: "NTFS MFT enumeration is Windows-only".to_string(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_low_level_volume_geometry() {
        #[cfg(windows)]
        {
            let geom = query_low_level_volume_geometry("C:");
            assert!(geom.is_some(), "Expected volume geometry for drive C:");
            let g = geom.unwrap();
            assert_eq!(g.drive_letter, "C:");
            assert_eq!(g.filesystem, "NTFS");
            assert!(g.is_ntfs);
            assert!(g.bytes_per_sector >= 512);
            assert!(g.bytes_per_cluster >= 512);
            assert!(g.total_clusters > 0);
        }
    }

    #[test]
    fn test_query_low_level_volume_geometry_nonexistent_drive() {
        #[cfg(windows)]
        {
            // Non-existent volume letter should return None without error or crash
            let geom = query_low_level_volume_geometry("X9:");
            assert!(geom.is_none());
        }
    }

    #[test]
    fn test_volume_geometry_serialization_roundtrip() {
        let sample = LowLevelVolumeGeometry {
            drive_letter: "E:".to_string(),
            filesystem: "exFAT".to_string(),
            bytes_per_sector: 512,
            bytes_per_cluster: 32768,
            bytes_per_file_record: 0,
            total_clusters: 1000000,
            free_clusters: 500000,
            mft_start_lcn: None,
            mft_valid_bytes: None,
            is_ntfs: false,
        };
        let serialized = serde_json::to_string(&sample).unwrap();
        let deserialized: LowLevelVolumeGeometry = serde_json::from_str(&serialized).unwrap();
        assert_eq!(sample, deserialized);
        assert_eq!(deserialized.filesystem, "exFAT");
        assert!(!deserialized.is_ntfs);
    }

    #[test]
    fn test_enumerate_ntfs_usn_summary_handles_invalid_drive_and_cancel() {
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let missing = enumerate_ntfs_usn_summary("X9:", &cancel, 1000);
        assert!(!missing.used_mft);
        assert!(!missing.note.is_empty());

        let pre_cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let c_res = enumerate_ntfs_usn_summary("C:", &pre_cancelled, 100);
        // Either access-denied cleanly (non-admin) or cleanly bounded at 0/low records when cancelled.
        assert!(!c_res.note.is_empty());
    }
}
