#!/bin/bash

# OneTap Firmware Audit Script
# Collects system/security diagnostic outputs from an Android device via adb
# Make sure adb is installed and the device is connected (adb devices)

echo "Starting OneTap audit..."

AUDIT="onetap_audit_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$AUDIT"

run() {
  echo "==== $1 ===="
  adb shell "$2" > "$AUDIT/$3"
  echo "Saved: $AUDIT/$3"
  echo ""
}

############################
# 0) Device identity & build
############################
run "Identity & Build" '
echo "== DEVICE & BUILD =="
getprop ro.product.manufacturer
getprop ro.product.model
getprop ro.build.version.release
getprop ro.build.version.sdk
getprop ro.build.fingerprint
getprop ro.build.tags
' "00_identity_build.txt"

########################################
# 1) Signature/integrity & SELinux state
########################################
run "Integrity & SELinux" '
echo "== SIGNATURE & AVB/VERIFY =="
getprop ro.boot.verifiedbootstate
getprop ro.boot.veritymode
getprop ro.boot.vbmeta.device_state
echo "== SELINUX =="
getenforce
cat /sys/fs/selinux/enforce 2>/dev/null || true
' "01_integrity_selinux.txt"

###################################
# 2) System partitions mount status
###################################
run "Mounts" '
echo "== MOUNTS =="
cat /proc/mounts | grep -E " /(system|vendor|product) " || true
' "02_mounts.txt"

#########################################
# 3) Debug interfaces & dev features OFF
#########################################
run "Debug Interfaces" '
echo "== DEV/DEBUG SETTINGS =="
settings get global development_settings_enabled
settings get global adb_enabled
settings get global adb_wifi_enabled
getprop service.adb.tcp.port
getprop persist.sys.usb.config
getprop sys.usb.state
' "03_debug_ifaces.txt"

########################################################
# 4) App install/sideload restrictions & Play controls
########################################################
run "Install/Sideload Policies" '
echo "== INSTALL/SIDELOAD SETTINGS =="
settings get secure install_non_market_apps 2>/dev/null || true
settings get global package_verifier_enable 2>/dev/null || true
cmd package get-install-location 2>/dev/null || true
' "04_install_policy.txt"

####################################
# 5) Package inventory (allowlisting)
####################################
run "Package Inventory" '
echo "== SYSTEM PACKAGES =="
pm list packages -s | sort
echo "== THIRD-PARTY PACKAGES =="
pm list packages -3 | sort
' "05_packages.txt"

###########################################
# 6) Running processes & background svcs
###########################################
run "Processes & Services" '
echo "== RUNNING PROCESSES =="
ps -A | sort -k9
echo "== SERVICES SUMMARY =="
dumpsys activity processes | head -n 300
' "06_processes_services.txt"

#########################################
# 7) Explicit checks for TR069/remote mgmt
#########################################
run "TR069 Scan" '
echo "== TR069/REMOTE MGMT SCAN =="
ps -A | grep -Ei "tr-?069|cwmp|acs|genieacs|omci" || echo "None"
getprop | grep -Ei "tr-?069|cwmp|acs" || echo "No related props"
' "07_tr069_scan.txt"

####################################
# 8) Network exposure (listeners only)
####################################
run "Network Listeners" '
echo "== LISTEN SOCKETS =="
ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || echo "ss/netstat not available"
' "08_network_listeners.txt"

#######################################
# 9) Firewall snapshot (if iptables exists)
#######################################
run "Firewall & Routing" '
echo "== IPTABLES FILTER =="
iptables -L -n -v 2>/dev/null || echo "iptables not available"
echo "== IP RULES =="
ip rule show 2>/dev/null || true
echo "== ROUTES =="
ip route show 2>/dev/null || true
' "09_firewall_routing.txt"

#############################################
# 10) Certificate store (no extra root certs)
#############################################
run "Certificate Store" '
echo "== SYSTEM CA CERTS =="
ls -1 /system/etc/security/cacerts 2>/dev/null | wc -l
echo "== VENDOR CA CERTS =="
ls -1 /vendor/etc/security/cacerts 2>/dev/null | wc -l
echo "== SAMPLE CERT LIST =="
ls -1 /system/etc/security/cacerts /vendor/etc/security/cacerts 2>/dev/null | head -n 20
' "10_cert_store.txt"

#########################################
# 11) SELinux denials quick glance
#########################################
run "SELinux AVC Logs" '
echo "== RECENT AVC DENIALS (if any) =="
logcat -b events -d 2>/dev/null | grep -i avc | tail -n 50 || echo "No recent AVC denials"
' "11_selinux_avc.txt"

###################################
# 12) Kernel & OS version reference
###################################
run "Kernel & Patch Levels" '
echo "== KERNEL =="
uname -a
echo "== SECURITY PATCH LEVELS =="
getprop ro.build.version.security_patch
getprop ro.vendor.build.security_patch
' "12_kernel_patches.txt"

#############################################
# 13) Storage, logs, and OneTap app footprints
#############################################
run "Storage Snapshot" '
echo "== DISK USAGE =="
df -h
echo "== ONETAP APP PRIVATE DIRS =="
ls -l /sdcard/Android/data 2>/dev/null | head -n 100
' "13_storage_logs.txt"

#######################################################
# 14) Kiosk/LockTask mode & device policy constraints
#######################################################
run "Device Policy" '
echo "== DEVICE POLICY =="
dumpsys device_policy | sed -n "1,200p"
echo "== LOCK TASK MODE STATE =="
dumpsys activity activities | grep -i lockTask -n || true
' "14_kiosk_dpc.txt"

##########################################################
# 15) AppOps snapshot (sensitive ops not broadly granted)
##########################################################
run "AppOps Snapshot" '
echo "== APPOPS SNAPSHOT =="
appops top -n 20 2>/dev/null || echo "appops top not available"
' "15_appops.txt"

############################################
# 16) Versions of calling apps
############################################
run "Calling App Versions" '
echo "== CALL APP VERSIONS =="
dumpsys package com.google.android.apps.meetings | grep -i versionName -n || true
dumpsys package us.zoom.videomeetings | grep -i versionName -n || true
dumpsys package com.microsoft.teams | grep -i versionName -n || true
dumpsys package com.cisco.webex.meetings | grep -i versionName -n || true
' "16_callapps_versions.txt"

echo ""
echo "✅ Audit complete. Files saved under: $AUDIT"
echo "You can now zip and share the folder."
