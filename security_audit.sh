#!/bin/bash

critical_count=0
warning_count=0
review_count=0
good_count=0

check_user(){
echo "=== User Information ==="
whoami
id
}

show_summary() {
    echo ""
    echo "=== Security Audit Summary ==="
    echo "CRITICAL: $critical_count"
    echo "WARNING: $warning_count"
    echo "REVIEW: $review_count"
    echo "GOOD: $good_count"
}

check_permission_finding() {
    file="$1"
    permissions="$2"

    case "$permissions" in
        777)
	    critical_count=$((critical_count + 1))
            echo "[CRITICAL] $file"
            echo "Permissions: $permissions"
            echo "Reason: Everyone has read, write, and execute permissions."
            echo "Recommendation: Apply least-privilege permissions."
            ;;

        666)
		warning_count=$((warning_count + 1))
            echo "[WARNING] $file"
            echo "Permissions: $permissions"
            echo "Reason: Everyone has read and write permissions."
            echo "Recommendation: Remove unnecessary write access."
            ;;

        600)
	    good_count=$((good_count + 1))
            echo "[GOOD] $file"
            echo "Permissions: $permissions"
            echo "Reason: Only the owner has read and write access."
            echo "Recommendation: No immediate action required."
            ;;

        *)
	    review_count=$((review_count + 1))
            echo "[REVIEW] $file"
            echo "Permissions: $permissions"
            echo "Reason: Permission configuration requires review."
            echo "Recommendation: Verify that the permissions follow least privilege."
            ;;
    esac
}

check_permissions() {
echo "=== File Permission Audit==="

for file in *.txt
do
	[ -f "$file" ] || continue
	permissions=$(stat -c "%a" "$file")
	check_permission_finding "$file" "$permissions"
done

}

check_directories() {
    echo "=== Directory Permission Audit ==="

    for item in *
    do
        if [ -d "$item" ]; then
            permissions=$(stat -c "%a" "$item")

            check_directory_finding "$item" "$permissions"
       fi
    done
}

check_directory_finding() {
    directory="$1"
    permissions="$2"

    case "$permissions" in
        700|750|755)
	    good_count=$((good_count + 1))
            echo "[GOOD] $directory"
            echo "Permissions: $permissions"
            echo "Reason: Directory write access is restricted."
            echo "Recommendation: No immediate action required."
            ;;

        770)
	    review_count=$((review_count + 1))
            echo "[REVIEW] $directory"
            echo "Permissions: $permissions"
            echo "Reason: Group members have write access."
            echo "Recommendation: Verify that group write access is required."
            ;;

        777)
    	    review_count=$((review_count + 1))
            echo "[REVIEW] $directory"
            echo "Permissions: $permissions"
            echo "Reason: All users have write access."
            echo "Recommendation: Review and restrict unnecessary write access."
            ;;

        *)
            echo "[REVIEW] $directory"
            echo "Permissions: $permissions"
            echo "Reason: Directory permissions require review."
            echo "Recommendation: Verify permissions follow least privilege."
            ;;
    esac
}


check_sudo(){
	echo "=== Sudo Privilege Check ==="
	uid=$(id -u)
	if [ "$uid" = "0" ]; then
		echo "WARNING: current user is root"
	elif groups | grep -qw sudo; then
		echo "INFO: User is in sudo group"
	else 
		echo "INFO: User is not in sudo group"
	fi
}

check_processes(){
echo "=== Running Processes ==="
ps -eo user,pid,comm | head -10
}
check_root_processes() {
    echo "=== Root Process Audit ==="

    ps -eo user,pid,comm | awk '$1 == "root" {print}'
}

check_network() {
    echo "=== Network Service Audit ==="

    ss -tuln

    echo "=== Network Security Review ==="

    tcp_count=$(ss -tln | tail -n +2 | wc -l)
    udp_count=$(ss -uln | tail -n +2 | wc -l)

    echo "TCP listening sockets: $tcp_count"
    echo "UDP sockets: $udp_count"
}


check_user
check_permissions
check_directories
check_sudo
check_processes
check_root_processes
check_network
show_summary

