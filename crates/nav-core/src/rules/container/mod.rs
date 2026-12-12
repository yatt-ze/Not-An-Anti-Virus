mod disk_image_root_executable;
mod uninspected_container;

pub use disk_image_root_executable::DiskImageRootRule;
pub use uninspected_container::{
    disk_image_format_of_file, is_mountable_image_signal, UninspectedContainerRule,
    UNINSPECTED_CONTAINER_ID,
};

#[cfg(test)]
mod tests;
