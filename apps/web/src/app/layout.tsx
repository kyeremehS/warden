import Nav from "./nav";

export const metadata = {
  title: "Warden",
  description: "AI security agent platform",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body style={{ margin: 0, fontFamily: "system-ui, sans-serif" }}>
        <Nav />
        <main style={{ padding: "1rem 2rem" }}>{children}</main>
      </body>
    </html>
  );
}
