const messages = {
  signin: 'Sign in to open the employee page.',
  state: 'Sign-in refused. The callback did not match this browser’s sign-in request.',
  failed: 'Sign-in could not be completed. Start again or check the Auth registration.',
  denied: 'Auth refused access. Ask your administrator to check your app assignment.',
  unavailable: 'Could not start sign-in. Check that Auth is running and configured.',
  'signed-out': 'You are signed out.',
  'local-signout': 'You are signed out of this app. Open Auth to finish signing out there.',
};

export default async function Home({ searchParams }) {
  const { status } = await searchParams;
  return (
    <>
      <h1>Auth Next.js quickstart</h1>
      {typeof status === 'string' && Object.hasOwn(messages, status) && (
        <p role="status">{messages[status]}</p>
      )}
      <a href="/auth/signin">Sign in with Auth</a>
    </>
  );
}
