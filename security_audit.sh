#!/bin/bash

critical_count=0
warning_count=0
review_count=0
good_count=0

show_summary() {
    echo ""
    echo "=== Security Audit Summary ==="
    echo "CRITICAL: $critical_count"
    echo "WARNING: $warning_count"
    echo "REVIEW: $review_count"
    echo "GOOD: $good_count"
}



check_firewall_security() {
    echo ""
    echo "=== Firewall Security Audit ==="

    manager_active=0
    config_detected=0
    tools_found=0
    inspection_success=0
    inspection_errors=0

    # Check UFW
    if command -v ufw >/dev/null 2>&1; then
        echo ""
        echo "--- UFW ---"
        tools_found=$((tools_found + 1))

        if ufw_output=$(sudo ufw status 2>&1); then
            inspection_success=$((inspection_success + 1))

            if echo "$ufw_output" | grep -qiE '^Status:[[:space:]]*active'; then
                echo "[ACTIVE] UFW firewall is running."
                manager_active=$((manager_active + 1))

            elif echo "$ufw_output" | grep -qiE '^Status:[[:space:]]*inactive'; then
                echo "[INACTIVE] UFW firewall is not active."

            else
                echo "[ERROR] Unable to determine UFW status."
            fi
        else
            inspection_errors=$((inspection_errors + 1))
            echo "[ERROR] Could not inspect UFW status."
        fi
    fi

    # Check Firewalld
    if command -v firewall-cmd >/dev/null 2>&1; then
        echo ""
        echo "--- Firewalld ---"
        tools_found=$((tools_found + 1))

        firewalld_status=$(sudo firewall-cmd --state 2>&1)
        firewalld_exit=$?

        if [ "$firewalld_status" = "running" ]; then
            inspection_success=$((inspection_success + 1))
            manager_active=$((manager_active + 1))
            echo "[ACTIVE] Firewalld is running."

        elif echo "$firewalld_status" | grep -qi 'not running'; then
            inspection_success=$((inspection_success + 1))
            echo "[INACTIVE] Firewalld is not running."

        else
            inspection_errors=$((inspection_errors + 1))
            echo "[ERROR] Could not determine Firewalld status."
        fi
    fi

    # Check nftables
    if command -v nft >/dev/null 2>&1; then
        echo ""
        echo "--- nftables ---"
        tools_found=$((tools_found + 1))

        if nft_output=$(sudo nft list ruleset 2>&1); then
            inspection_success=$((inspection_success + 1))

            nft_tables=$(printf '%s\n' "$nft_output" | grep -cE '^table ')
            nft_chains=$(printf '%s\n' "$nft_output" | grep -cE '^[[:space:]]*chain ')

            if [ "$nft_tables" -gt 0 ]; then
                echo "[CONFIGURATION FOUND] Tables: $nft_tables"
                echo "[CONFIGURATION FOUND] Chains: $nft_chains"
                config_detected=$((config_detected + 1))
            else
                echo "[EMPTY] No nftables tables detected."
            fi
        else
            inspection_errors=$((inspection_errors + 1))
            echo "[ERROR] Could not inspect nftables rules."
        fi
    fi

    # Check IPv4 iptables
    if command -v iptables-save >/dev/null 2>&1; then
        echo ""
        echo "--- iptables (IPv4) ---"
        tools_found=$((tools_found + 1))

        if iptables_output=$(sudo iptables-save 2>&1); then
            inspection_success=$((inspection_success + 1))

            iptables_rules=$(printf '%s\n' "$iptables_output" | grep -cE '^-A ')
            iptables_policy=$(printf '%s\n' "$iptables_output" | grep -cE '^:(INPUT|FORWARD|OUTPUT) (DROP|REJECT) ')

            if [ "$iptables_rules" -gt 0 ] || [ "$iptables_policy" -gt 0 ]; then
                echo "[CONFIGURATION FOUND] IPv4 rules: $iptables_rules"
                echo "[CONFIGURATION FOUND] Restrictive default policies: $iptables_policy"
                config_detected=$((config_detected + 1))
            else
                echo "[EMPTY] No IPv4 filtering rules or restrictive default policies detected."
            fi
        else
            inspection_errors=$((inspection_errors + 1))
            echo "[ERROR] Could not inspect IPv4 iptables."
        fi
    fi

    # Check IPv6 iptables
    if command -v ip6tables-save >/dev/null 2>&1; then
        echo ""
        echo "--- iptables (IPv6) ---"
        tools_found=$((tools_found + 1))

        if ip6tables_output=$(sudo ip6tables-save 2>&1); then
            inspection_success=$((inspection_success + 1))

            ip6tables_rules=$(printf '%s\n' "$ip6tables_output" | grep -cE '^-A ')
            ip6tables_policy=$(printf '%s\n' "$ip6tables_output" | grep -cE '^:(INPUT|FORWARD|OUTPUT) (DROP|REJECT) ')

            if [ "$ip6tables_rules" -gt 0 ] || [ "$ip6tables_policy" -gt 0 ]; then
                echo "[CONFIGURATION FOUND] IPv6 rules: $ip6tables_rules"
                echo "[CONFIGURATION FOUND] Restrictive default policies: $ip6tables_policy"
                config_detected=$((config_detected + 1))
            else
                echo "[EMPTY] No IPv6 filtering rules or restrictive default policies detected."
            fi
        else
            inspection_errors=$((inspection_errors + 1))
            echo "[ERROR] Could not inspect IPv6 iptables."
        fi
    fi

    # Final assessment
    echo ""
    echo "=== Firewall Assessment ==="

    if [ "$manager_active" -gt 0 ]; then
        review_count=$((review_count + 1))
        echo "[REVIEW] An active firewall manager was detected."
        echo "[INFO] Review its rules and policies to assess traffic protection."

    elif [ "$config_detected" -gt 0 ]; then
        review_count=$((review_count + 1))
        echo "[REVIEW] Firewall configuration was detected."
        echo "[INFO] Review the rules and policies to assess their effectiveness."

    elif [ "$inspection_success" -gt 0 ]; then
        warning_count=$((warning_count + 1))
        echo "[WARNING] No firewall configuration was detected through the successfully inspected tools."
        echo "[INFO] Other firewall layers have not been assessed."

    elif [ "$tools_found" -eq 0 ]; then
        review_count=$((review_count + 1))
        echo "[REVIEW] No supported firewall inspection tools were found."

    else
        review_count=$((review_count + 1))
        echo "[REVIEW] Firewall status could not be determined."
    fi

    if [ "$inspection_errors" -gt 0 ]; then
        echo "[INFO] Inspection errors: $inspection_errors"
    fi
}


check_ssh_security() {
    echo ""
    echo "=== SSH Security Audit ==="

    if ! command -v sshd >/dev/null 2>&1; then
        review_count=$((review_count + 1))
        echo "[REVIEW] OpenSSH server is not installed."
        return
    fi

    if ! ssh_config=$(sudo sshd -T 2>/dev/null) || [ -z "$ssh_config" ]; then
        review_count=$((review_count + 1))
        echo "[REVIEW] Unable to read effective SSH configuration."
        return
    fi

    permit_root=$(echo "$ssh_config" | awk '$1 == "permitrootlogin" {print $2}')
    password_auth=$(echo "$ssh_config" | awk '$1 == "passwordauthentication" {print $2}')
    public_key=$(echo "$ssh_config" | awk '$1 == "pubkeyauthentication" {print $2}')
    x11_forward=$(echo "$ssh_config" | awk '$1 == "x11forwarding" {print $2}')
    tcp_forward=$(echo "$ssh_config" | awk '$1 == "allowtcpforwarding" {print $2}')

    echo "Root Login: $permit_root"
    echo "Password Authentication: $password_auth"
    echo "Public Key Authentication: $public_key"
    echo "X11 Forwarding: $x11_forward"
    echo "TCP Forwarding: $tcp_forward"

    # Root login assessment
    case "$permit_root" in
        yes)
            critical_count=$((critical_count + 1))
            echo "[CRITICAL] Direct root SSH login is permitted."
            ;;
        no)
            good_count=$((good_count + 1))
            echo "[GOOD] Direct root SSH login is completely disabled."
            ;;
        prohibit-password)
            review_count=$((review_count + 1))
            echo "[REVIEW] Root SSH login using passwords is prohibited, but key-based login is allowed."
            ;;
        forced-commands-only)
            review_count=$((review_count + 1))
            echo "[REVIEW] Root key-based login is restricted to forced commands."
            ;;
        *)
            review_count=$((review_count + 1))
            echo "[REVIEW] Root login configuration is unknown or unavailable."
            ;;
    esac

    # Password authentication
    case "$password_auth" in
        yes)
            warning_count=$((warning_count + 1))
            echo "[WARNING] Password-based SSH authentication is enabled."
            ;;
        no)
            good_count=$((good_count + 1))
            echo "[GOOD] Password-based SSH authentication is disabled."
            ;;
        *)
            review_count=$((review_count + 1))
            echo "[REVIEW] Password authentication setting could not be determined."
            ;;
    esac

    # Public-key authentication
    case "$public_key" in
        yes)
            good_count=$((good_count + 1))
            echo "[GOOD] Public-key authentication is enabled."
            ;;
        no)
            review_count=$((review_count + 1))
            echo "[REVIEW] Public-key authentication is disabled."
            ;;
        *)
            review_count=$((review_count + 1))
            echo "[REVIEW] Public-key authentication setting could not be determined."
            ;;
    esac

    # X11 forwarding
    case "$x11_forward" in
        yes)
            review_count=$((review_count + 1))
            echo "[REVIEW] X11 forwarding is enabled."
            ;;
        no)
            good_count=$((good_count + 1))
            echo "[GOOD] X11 forwarding is disabled."
            ;;
        *)
            review_count=$((review_count + 1))
            echo "[REVIEW] X11 forwarding setting could not be determined."
            ;;
    esac

    # TCP forwarding
    case "$tcp_forward" in
        yes)
            review_count=$((review_count + 1))
            echo "[REVIEW] TCP forwarding is enabled."
            ;;
        no)
            good_count=$((good_count + 1))
            echo "[GOOD] TCP forwarding is disabled."
            ;;
        *)
            review_count=$((review_count + 1))
            echo "[REVIEW] TCP forwarding setting could not be determined."
            ;;
    esac
}

check_user(){
echo "=== User Information ==="
whoami
id
}

check_permission_finding() {
    file="$1"
    permissions="$2"

    owner=$(( (8#$permissions >> 6) & 7 ))
    group=$(( (8#$permissions >> 3) & 7 ))
    others=$(( 8#$permissions & 7 ))

    if (( others & 2 )); then
        critical_count=$((critical_count + 1))
        echo "[CRITICAL] $file"
        echo "Permissions: $permissions"
        echo "Reason: Other users have write permission."
        echo "Recommendation: Remove unnecessary write access."

    elif (( group & 2 )); then
        review_count=$((review_count + 1))
        echo "[REVIEW] $file"
        echo "Permissions: $permissions"
        echo "Reason: Group members have write permission."
        echo "Recommendation: Verify that group write access is required."

    else
        good_count=$((good_count + 1))
        echo "[GOOD] $file"
        echo "Permissions: $permissions"
        echo "Reason: Group and others do not have write permission."
        echo "Recommendation: Review ownership and access requirements."
    fi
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

check_processes() {
    echo "=== Non-Root Running Processes ==="
    ps -eo user,pid,comm | awk 'NR == 1 || $1 != "root"' | head -10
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

check_network_exposure() {
    echo ""
    echo "=== Network Exposure Detection ==="

    if ! command -v ss >/dev/null 2>&1; then
        echo "[REVIEW] The ss utility is unavailable."
        echo "[INFO] Install the iproute2 package to enable socket auditing."
        review_count=$((review_count + 1))
        return
    fi

    echo "[INFO] Inspecting TCP and UDP sockets..."

    socket_output=$(sudo ss -H -tulnp 2>&1)
    status=$?

    if [ "$status" -ne 0 ]; then
        echo "[ERROR] Unable to retrieve network socket information."
        echo "$socket_output"
        return
    fi

    if [ -z "$socket_output" ]; then
        echo "[GOOD] No listening TCP or bound UDP sockets detected."
        good_count=$((good_count + 1))
        return
    fi

    echo ""
    echo "--- Socket Exposure Findings ---"

    classified=$(printf '%s\n' "$socket_output" | awk '
    {
        local_address = $5
        address = local_address

        if (address ~ /^\[/) {
            sub(/^\[/, "", address)
            sub(/\]:[^]]*$/, "", address)
        } else {
            sub(/:[^:]*$/, "", address)
        }

        if (address == "127.0.0.1" ||
            address ~ /^127\./ ||
            address == "::1") {
            category = "LOOPBACK"
        }
        else if (address == "0.0.0.0" ||
                 address == "::" ||
                 address == "*") {
            category = "ALL-INTERFACES"
        }
        else {
            category = "SPECIFIC-INTERFACE"
        }

        print "[" category "] " $0
    }')

    echo "$classified"

    loopback_count=$(printf '%s\n' "$classified" | grep -c '^\[LOOPBACK\]')
    wildcard_count=$(printf '%s\n' "$classified" | grep -c '^\[ALL-INTERFACES\]')
    specific_count=$(printf '%s\n' "$classified" | grep -c '^\[SPECIFIC-INTERFACE\]')

    echo ""
    echo "=== Network Exposure Summary ==="
    echo "Loopback sockets: $loopback_count"
    echo "All-interface sockets: $wildcard_count"
    echo "Specific-interface sockets: $specific_count"

    if [ "$wildcard_count" -gt 0 ]; then
        warning_count=$((warning_count + 1))
        echo "[WARNING] Services are bound to all network interfaces."
        echo "[RECOMMENDATION] Review whether these services need network-wide access."
    fi

    if [ "$specific_count" -gt 0 ]; then
        review_count=$((review_count + 1))
        echo "[REVIEW] Services are bound to specific non-loopback addresses."
        echo "[RECOMMENDATION] Verify their network accessibility and firewall rules."
    fi

    if [ "$loopback_count" -gt 0 ]; then
        good_count=$((good_count + 1))
        echo "[GOOD] Loopback-only sockets were detected."
    fi
}


check_user
check_permissions
check_directories
check_sudo
check_processes
check_root_processes
check_network
check_network_exposure
check_ssh_security
check_firewall_security
show_summary
