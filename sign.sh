#!/bin/sh
#Copyright (c) 2020 Divested Computing Group
#License: GPL-2.0

sign() {
	checksum=$1;
	echo "GPG signing $checksum";
	gpg --sign --local-user B1D0FA504DC0D879B4A9DF103769541ACF3E4FF5 --clearsign "$checksum";
	if [ "$?" -eq "0" ]; then
		mv -f "$checksum.asc" "$checksum";
	fi;
}

signAll() {
	for checksum in */sha256sums; do
		sign "$checksum";
	done;
}
