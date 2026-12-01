import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { currentEmployee, sessionCookies, settings } from '../../lib/auth.mjs';

export const dynamic = 'force-dynamic';

export default async function ProtectedPage() {
  const { session } = sessionCookies(settings().app);
  const id = (await cookies()).get(session)?.value;
  const employee = await currentEmployee(id).catch(() => null);
  if (!employee) redirect('/?status=signin');

  return (
    <>
      <h1>Employee page</h1>
      <p>Signed in as {employee.email}</p>
      <form action="/auth/logout" method="post">
        <button type="submit">Sign out</button>
      </form>
    </>
  );
}
