import type { Metadata } from "next";
import type { ReactNode } from "react";
import "../styles/tokens.css";
import "../styles/global.css";

export const metadata: Metadata = {
  title: "BellGuard | Post-Quantum Smart Accounts for AI Agents on Stellar",
  description:
    "Deploy a FIPS 204 ML-DSA-65 smart account on Stellar Protocol 30 Testnet, delegate bounded Ed25519 AI agent keys, and test live on-chain policy enforcement.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&family=Space+Grotesk:wght@300;400;500;700&display=swap"
          rel="stylesheet"
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
