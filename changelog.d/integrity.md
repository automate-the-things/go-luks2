### Added

- **integrity**: A volume that cryptsetup formatted with `--integrity hmac-sha256` or `hmac-sha512` now unlocks and opens, with dm-integrity mapped at `<name>_dif` under the volume. `luks2.Target` gains an `Integrity` field. ([#597](../../issues/597))
- **integrity**: `FormatParams.Integrity` and `luks2 create --integrity <type>` (`hmac-sha256`, `hmac-sha512`; block devices only) format authenticated volumes that cryptsetup opens. An unknown combination is refused with `ErrUnsupported`, and a non-approved one in FIPS mode with `ErrFIPSNotApproved`, before the device is opened. ([#597](../../issues/597))
- **integrity**: A modified sector of an authenticated volume fails to read with `EIO`. A sector or device put back to an older authentic copy is not detected. ([#597](../../issues/597))

### Fixed

- **integrity**: With `Integrity` set, `FormatParams.Validate` refuses the `KeyslotCipher` and `KeyslotKeySize` values that `Format` refuses. ([#652](../../issues/652))
