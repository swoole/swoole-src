#!/bin/sh -e
__CURRENT__=$(pwd)
__DIR__=$(cd "$(dirname "$0")";pwd)

cd "${__DIR__}/"

apt update
bash ./install-deps-on-ubuntu.sh

# sshd
apt install -y openssh-server
if ! id -u swoole_ssh2_test_user > /dev/null 2>&1; then
    useradd -m -s /bin/bash swoole_ssh2_test_user
fi
echo 'swoole_ssh2_test_user:swoole_ssh2_test_pass' | chpasswd
mkdir -p /home/swoole_ssh2_test_user/.ssh
cat ../tests/swoole_ssh2/testkey_ed25519.pub ../tests/swoole_ssh2/testkey_ecdsa.pub \
    > /home/swoole_ssh2_test_user/.ssh/authorized_keys
chmod 700 /home/swoole_ssh2_test_user/.ssh
chown -R swoole_ssh2_test_user:swoole_ssh2_test_user /home/swoole_ssh2_test_user/.ssh
if ! id -u swoole_ssh2_truncated_scp_user > /dev/null 2>&1; then
    useradd -m -s /bin/sh swoole_ssh2_truncated_scp_user
fi
echo 'swoole_ssh2_truncated_scp_user:swoole_ssh2_truncated_scp_pass' | chpasswd
install -m 0555 ./truncated_scp_server.sh /usr/local/bin/swoole-truncated-scp-server
if ! id -u swoole_ssh2_refused_close_user > /dev/null 2>&1; then
    useradd -m -s /bin/sh swoole_ssh2_refused_close_user
fi
echo 'swoole_ssh2_refused_close_user:swoole_ssh2_refused_close_pass' | chpasswd
mkdir -p /etc/ssh/sshd_config.d
printf '%s\n' 'AcceptEnv SWOOLE_TEST_*' 'PasswordAuthentication yes' 'AllowTcpForwarding yes' \
    > /etc/ssh/sshd_config.d/swoole-tests.conf
printf '%s\n' 'Match User swoole_ssh2_truncated_scp_user' \
    '    ForceCommand /usr/local/bin/swoole-truncated-scp-server' >> /etc/ssh/sshd_config.d/swoole-tests.conf
printf '%s\n' 'Match User swoole_ssh2_refused_close_user' \
    '    ForceCommand internal-sftp -P close' >> /etc/ssh/sshd_config.d/swoole-tests.conf
mkdir -p /run/sshd
sshd -t || { echo 'sshd configuration is invalid'; exit 1; }
sshd -T -C user=swoole_ssh2_test_user,host=localhost,addr=127.0.0.1 | grep -qx 'allowtcpforwarding yes' || {
    echo 'SSH forwarding is disabled for the SSH2 test user'
    exit 1
}
service ssh start

bash ./install-liburing.sh

cd -
