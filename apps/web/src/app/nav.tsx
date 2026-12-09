import Link from "next/link";

const navStyle = {
  display: "flex",
  gap: "1.5rem",
  padding: "1rem",
  borderBottom: "1px solid #ddd",
  alignItems: "center",
} as const;

const linkStyle = { textDecoration: "none", color: "#111" } as const;

export default function Nav() {
  return (
    <nav style={navStyle}>
      <strong>Warden</strong>
      <Link href="/" style={linkStyle}>Overview</Link>
      <Link href="/incidents" style={linkStyle}>Incidents</Link>
      <Link href="/scopes" style={linkStyle}>Scopes</Link>
    </nav>
  );
}
