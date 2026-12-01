# Short-lived Linux SSH access

Auth's **SSH access** page issues OpenSSH user certificates for ten minutes. A certificate is bound to the engineer's Ed25519 key and carries one principal for that engineer and server group. Each organization has its own certificate authority (CA).

## Set up a server group

1. In **People**, create or choose the Auth group whose members can reach the servers. Set up an individual Linux account for each engineer who needs access.
2. Sign in as an Auth administrator with a passkey, confirm your email in **Sign-in methods**, and open **SSH access**. Add a server group linked to the Auth group. Auth creates the organization's CA when you add the first group.
3. Copy the displayed CA public key to `/etc/ssh/auth-user-ca.pub` on the servers and add the following to `sshd_config`.

   ```sshdconfig
   TrustedUserCAKeys /etc/ssh/auth-user-ca.pub
   AuthorizedPrincipalsFile /etc/ssh/auth-principals/%u
   ```

4. Under **Linux account principals**, find each engineer by email. Add the listed principal, one per line, to the file for their own local Linux username on each appropriate server. Keep the CA file, principals directory, and account files owned by root and writable only by root. Trust only the CA of the organization that manages the servers. Use the principal for the intended server group on each host.
5. Validate the configuration with `sshd -t` and reload the daemon. To make a host certificate-only, also disable its standalone authorized keys, passwords and keyboard-interactive authentication. Keep a separate recovery path while testing the new setup.

An Auth archive carries the server groups and their mappings. The CA private key stays encrypted in the source installation. After an export and restore, sign in as an administrator with a passkey and fresh email confirmation. On **SSH access**, choose **Set up certificate authority**, then replace the old CA public key on the servers and reload OpenSSH. The restored mappings retain the Linux account principals.

## Get a certificate and connect

1. Generate an Ed25519 OpenSSH key with `ssh-keygen -t ed25519` if you do not already have one. Sign in to Auth with a passkey and open **SSH access**. Select your server group and paste the line from your `.pub` file.
2. Choose **Prepare key verification**. Run the displayed command locally within five minutes. Use the private key corresponding to the public key you supplied. Paste the resulting SSH signature into Auth, then issue and download the certificate.
3. Connect using the account and host assigned by your administrator. For example, if you downloaded the certificate into your current directory, run:

   ```sh
   ssh -i ~/.ssh/id_ed25519 -o CertificateFile=./id_ed25519-cert.pub username@server
   ```

Auth records issuance in **Activity**, including the person, server group, certificate serial, public key fingerprint and expiry. Removing a group assignment, suspending a person or removing a server group blocks new issuance. OpenSSH can still accept an issued certificate until its expiry. For immediate denial of new connections, remove the corresponding principal from the server. Certificate expiry applies at authentication and does not end a connection already open.

## Run the local acceptance test

With the seed's dependencies and OpenSSH client and server installed on Linux, run `node --test tests/auth/ssh.test.mjs`. The test starts a loopback-only `sshd` under the current user and generates its own host and client keys. It uses `/usr/sbin/sshd` by default. Set `AUTH_SSHD` to an absolute executable path if your distribution installs it elsewhere.
