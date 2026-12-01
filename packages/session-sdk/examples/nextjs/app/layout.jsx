export const metadata = { title: 'Auth Next.js quickstart' };

export default function Layout({ children }) {
  return (
    <html lang="en">
      <body><main>{children}</main></body>
    </html>
  );
}
