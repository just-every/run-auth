People sign in with a passkey or email link. Employers can also enable web password sign-in for selected groups. Administration always requires a passkey.

## Email links

At `/signin` a person enters their email address and chooses **Email me a sign-in link**. The link works only in the browser that asked for it, once, for a short time. If a link is expired, already used or opened in another browser, Auth explains how to retry and offers **Request a fresh link**. A suspended account cannot regain access with an old link.

An email-link session can use the apps a person is allowed into and manage their own account. It cannot administer Auth.

## Passkeys

A passkey lives in the person's device or password manager and signs in with a touch: fingerprint, face or device PIN. To register one, a person confirms their email in that browser first (**Sign-in methods**, **Confirm my email**), then chooses **Register a passkey**. To add a second passkey, sign in with the first.

Passkeys belong to the issuer host they were made on. Moving Auth to another host is a provider move: people register new passkeys and each app's owner approves the new link.

Every so often Auth asks a passkey user to confirm their email again; **Sign-in methods** says when.

## Web passwords

An administrator can enable web password sign-in for a group under **Sign-in methods**. Eligible members sign in with a passkey, confirm their work email in that browser, and set or change their password under **Web password** in **My account**. Use at least 12 characters. At `/signin`, choose **Use a password** and enter your work email and password.

Without a published policy, group-only password sign-in locks for 15 minutes after ten consecutive failures. A passkey still works during that time. Apps that require a stronger factor keep that requirement. Losing your last enabled group ends your Auth password sessions.

## Workforce passwords

An employer owner can enable **Workforce passwords** on **Sign-in methods** using a passkey and a fresh email confirmation. Eligible employees with a registered passkey can then open **Use a workforce password** on `/signin` and choose **Reset or unlock your password**. Confirm your work email in that browser and use the passkey registered to your account. Choose **Set or reset with passkey** to set a password of at least 12 characters, or **Unlock with passkey** to keep your existing password after ten failed sign-in attempts.

Published password policies govern employee eligibility, minimum length and lockout. Where no policy has been published, existing group opt-ins remain in force. Employers without existing group opt-ins can enable workforce password sign-in with recovery using the hosted default.

Resetting takes effect immediately for hosted Auth sign-in and ends your existing password-based Auth sessions. Unlocking keeps the current password and sessions. Password sign-in is for employees on the native Auth sign-in path. Administrators, delegated roles and employees with a required sign-in provider use their existing sign-in and recovery methods.

## Changes that need a fresh email confirmation

Registering a passkey, completing or approving a recovery, and every administrator change (people, roles, domains and provider rules) also need an email confirmation in the same browser within the last ten minutes. If Auth asks, choose **Confirm my email** on **Sign-in methods**, open the link, then try again.

Requests from your signed-in session for your own address show mail throttling and the time until you can retry. Auth limits each address and person to five messages per hour, and each IP address to twenty requests per hour. Delivery failures are shown on Sign-in methods. A throttled or failed request never renews the ten-minute confirmation window. Requests for other addresses always keep the same private response.

## Required providers

If your company signs in with Google, Microsoft or Okta, Auth can require that provider for your email domain. People at that domain then sign in with the provider before using Auth, so turning someone off at the provider also ends their access here. The owner is exempt. Set the rule under **Required providers** on People or Sign-in methods. Provider settings are private: see [Auth commands](/docs/commands).

## Lost passkey

On **My account**, **Request passkey recovery** starts a recovery. It waits 72 hours unless another administrator approves it sooner, and every active session is notified, so a stranger cannot take over quietly. When it is ready, **Complete recovery** replaces the account's passkeys and you register a new one.

If you are the only administrator and you lose your passkey, see [Backup and restore](/docs/backup-and-restore#locked-out).

## Your profile and connected providers

**My account** shows your profile. You can change the details your company lets you change, such as your name or a preference an administrator made editable. A detail your HR system or an administrator holds shows who holds it, and only they can change it.

If your administrator configured providers such as Google, Microsoft or Okta, **Connect** adds one to your account. Auth asks you to confirm your email in this browser, then to sign in with the provider. It refuses an address that belongs to another person and an identity already connected to someone, and **Disconnect** refuses to remove the last way you can sign in.

