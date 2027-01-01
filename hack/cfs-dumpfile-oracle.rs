// Oracle helper for naedoko's composefs parity tests: builds a V1 EROFS
// image from a composefs dumpfile with SHA-512 object ids, which is
// bootc's digest configuration. mkcomposefs --from-file hardcodes
// Sha256HashValue, so this helper replicates its code path with the
// SHA-512 type parameter. The writer entry point (mkfs_erofs_versioned,
// V1) is the same function bootc calls through compute_image_id.
use anyhow::Result;
use composefs::dumpfile::dumpfile_to_filesystem;
use composefs::erofs::format::FormatVersion;
use composefs::erofs::writer::{ValidatedFileSystem, mkfs_erofs_versioned};
use composefs::fsverity::{FsVerityHashValue, Sha512HashValue, compute_verity};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let input = args.next().expect("usage: cfs-dumpfile-oracle <dumpfile> <output>");
    let output = args.next().expect("usage: cfs-dumpfile-oracle <dumpfile> <output>");
    let content = std::fs::read_to_string(input)?;
    let fs = dumpfile_to_filesystem::<Sha512HashValue>(&content)?;
    let vfs = ValidatedFileSystem::new(fs)?;
    let image = mkfs_erofs_versioned(&vfs, FormatVersion::V1);
    std::fs::write(&output, &image)?;
    let digest: Sha512HashValue = compute_verity(&image);
    println!("{}", digest.to_hex());
    Ok(())
}
