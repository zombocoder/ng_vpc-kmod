# FreeBSD port

`net/ng-vpc`, modelled on ng_policy-kmod's port. It installs
`ng_vpc.ko` into `${KMODDIR}` and `ng_vpc.4.gz` under
`${PREFIX}/share/man/man4`. `tests/` is not built.

`DISTVERSION` tracks `NG_VPC_VERSION`, which `NGM_VPC_GETVERSION`
reports. It is not the control ABI version (`NG_VPC_ABI_VERSION`); the
two move independently.

## Build checked

`make package` builds on FreeBSD 15.1-RELEASE-p8 (userland only;
nothing is loaded) from a tarball of the `v0.2.0` tree. The kernel
module and man page build with `-Werror`, and `make check-plist` finds
no differences. The package `ng-vpc-0.2.0.1501000.pkg` (categories
`kld net`) lists `ng_vpc.ko` under `/boot/modules` and `ng_vpc.4.gz`.

`distinfo` is made with `make makesum` from the tarball GitHub serves for
the tag and committed after it (it still holds the v0.1.0 entry until
then), because the tag cannot contain the hash of its own tarball.

## Not done

`poudriere testport` has not been run.

`portlint -AC` (2.25.0) reports only the missing `distinfo` entry for
0.2.0 before the tag; it is re-run once `distinfo` is made.
