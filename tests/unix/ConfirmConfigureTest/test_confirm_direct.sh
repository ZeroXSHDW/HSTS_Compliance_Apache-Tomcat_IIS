#!/bin/bash
source "$1"
# Call confirm_configure and check return value
confirm_configure
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    echo "SUCCESS:confirm_configure_returns_0"
else
    echo "FAIL:confirm_configure_returned_$exit_code"
fi
