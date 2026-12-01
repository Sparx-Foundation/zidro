//! The C API from `zigil/zigil_c.h`.

use std::ffi::c_char;

#[repr(C)]
pub struct zigil_image {
    _private: [u8; 0],
}

#[repr(C)]
pub struct zigil_pattern {
    _private: [u8; 0],
}

#[repr(C)]
pub struct zigil_matches {
    _private: [u8; 0],
}

pub const CAPTURE_REGISTER: u32 = 1;
pub const CAPTURE_IMMEDIATE: u32 = 2;
pub const CAPTURE_ADDRESS: u32 = 3;
pub const CAPTURE_MEMORY: u32 = 4;

#[repr(C)]
pub struct zigil_capture {
    pub kind: u32,
    pub width: u32,
    pub value: i64,
    pub reg: *const c_char,
    pub mem_segment: *const c_char,
    pub mem_base: *const c_char,
    pub mem_index: *const c_char,
    pub mem_scale: u32,
}

#[repr(C)]
pub struct zigil_binding {
    pub name: *const c_char,
    pub value: u64,
}

unsafe extern "C" {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn zigil_api_version() -> i32;
    pub fn zigil_image_analyze(
        data: *const u8,
        size: usize,
        loaded: i32,
        error: *mut c_char,
        error_size: usize,
    ) -> *mut zigil_image;
    pub fn zigil_image_base(image: *const zigil_image) -> u64;
    pub fn zigil_image_instruction_count(image: *const zigil_image) -> usize;
    pub fn zigil_image_free(image: *mut zigil_image);

    pub fn zigil_pattern_compile(
        text: *const c_char,
        length: usize,
        error: *mut c_char,
        error_size: usize,
    ) -> *mut zigil_pattern;
    pub fn zigil_pattern_variable_count(pattern: *const zigil_pattern) -> usize;
    pub fn zigil_pattern_variable_name(pattern: *const zigil_pattern, index: usize) -> *const c_char;
    pub fn zigil_pattern_free(pattern: *mut zigil_pattern);

    pub fn zigil_find_all(
        image: *const zigil_image,
        pattern: *const zigil_pattern,
        limit: usize,
        bindings: *const zigil_binding,
        binding_count: usize,
        error: *mut c_char,
        error_size: usize,
    ) -> *mut zigil_matches;
    pub fn zigil_matches_count(matches: *const zigil_matches) -> usize;
    pub fn zigil_match_rva(matches: *const zigil_matches, index: usize) -> u64;
    pub fn zigil_match_end_rva(matches: *const zigil_matches, index: usize) -> u64;
    pub fn zigil_match_capture(
        matches: *const zigil_matches,
        index: usize,
        variable: usize,
        out: *mut zigil_capture,
    ) -> i32;
    pub fn zigil_matches_free(matches: *mut zigil_matches);
}
