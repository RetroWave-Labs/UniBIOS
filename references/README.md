# BIOS format references

Anton Borisov’s amideco and awardeco are historical references for the two BIOS formats. They have separate BIOS parsers and share the decompression code in `src/kernel.c`. Download the original source archives from Debian, save them alongside `SHA256SUMS`, and run `sha256sum -c SHA256SUMS` from this directory to verify them.

- [amideco 0.31e source archive](https://archive.debian.org/debian/pool/main/a/amideco/amideco_0.31e.orig.tar.gz)
- [awardeco 0.2 source archive](https://archive.debian.org/debian/pool/main/a/awardeco/awardeco_0.2.orig.tar.gz)

The firmware regression tests compare original images, edited images, and flash readbacks to check the write profiles.

For small AMI logos, the decoded Pundit and Acer GRFX pixels were compared with the output of Veit Kannegieser’s AMI_PPM. GLE v1 decoding was also checked against the GLE/BMP pair and `GLEVIEW.PAS` in Robert Wrobel’s BMP2GLE archive. Regression tests compare RGB hashes and check that records survive a round trip. [AMI_PPM source code](https://kannegieser.net/veit/quelle/ami_ppm_src.arj)
