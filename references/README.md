# BIOS format references

Anton Borisov’s amideco and awardeco are historical references for the two BIOS formats. They have separate BIOS parsers and share the decompression code in `src/kernel.c`. Download the original source archives from Debian, save them alongside `SHA256SUMS`, and run `sha256sum -c SHA256SUMS` from this directory to verify them.

- [amideco 0.31e source archive](https://archive.debian.org/debian/pool/main/a/amideco/amideco_0.31e.orig.tar.gz)
- [awardeco 0.2 source archive](https://archive.debian.org/debian/pool/main/a/awardeco/awardeco_0.2.orig.tar.gz)

The firmware regression tests compare original images, edited images, and flash readbacks to check the write profiles.

The AMIBIOS 8 main module directory was checked against Michael Karcher's [ami_slab.c in 86Box BIOS Tools](https://github.com/86Box/bios-tools/blob/3ed0f475f1d395edc479a3f88344c4e7a1a05777/bios_extract/src/ami_slab.c). UniBIOS reads both the short directory and the variant with segment names. The parser checks descriptor references, names and the total size of initialized data.

The [86Box BIOS Tools analyzers](https://github.com/86Box/bios-tools/blob/3ed0f475f1d395edc479a3f88344c4e7a1a05777/biostools/analyzers.py) helped identify AMI Setup banners, `$$CT` register tables and DMI records. UniBIOS reads the AMI runtime identification block at `F000:F400` in the decoded runtime or the corresponding SLAB segment.

The PXE ROM ID pointer and UNDI header fields follow the structures in [iPXE's pxe.h](https://github.com/ipxe/ipxe/blob/83449702e09236dccebd4913d5823d5e00b643e0/src/arch/x86/include/pxe.h).

For small AMI logos, the decoded Pundit and Acer GRFX pixels were compared with the output of Veit Kannegieser’s AMI_PPM. GLE v1 decoding was also checked against the GLE/BMP pair and `GLEVIEW.PAS` in Robert Wrobel’s BMP2GLE archive. Regression tests compare RGB hashes and check that records survive a round trip. [AMI_PPM source code](https://kannegieser.net/veit/quelle/ami_ppm_src.arj)
