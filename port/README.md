# FreeBSD port

`net/ng-vpc`, modelled on ng_policy-kmod's port. It installs
`ng_vpc.ko` into `${KMODDIR}` and `ng_vpc.4.gz` under
`${PREFIX}/share/man/man4`. `tests/` is not built.

`DISTVERSION` tracks `NG_VPC_VERSION`, which `NGM_VPC_GETVERSION`
reports. It is not the control ABI version (`NG_VPC_ABI_VERSION`); the
two move independently.

## Build checked

`make package` builds on FreeBSD 15.1-RELEASE-p8 (userland only; nothing
is loaded) from the tarball GitHub serves for the `v0.1.0` tag. The kernel
module and man page build with `-Werror`, and `make check-plist` finds no
differences. The package `ng-vpc-0.1.0.1501000.pkg` (categories `kld net`)
lists `ng_vpc.ko` under `/boot/modules` and `ng_vpc.4.gz`. `portlint -C`
reports 0 fatal errors and one warning, a suggestion to set
`DEVELOPER=yes`.

`distinfo` is made with `make makesum` from that tarball and committed
after the tag, because the tag cannot contain the hash of its own tarball.

## Not done

`poudriere testport` has not been run.
