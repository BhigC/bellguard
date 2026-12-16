import { TESTNET_BUSD_ID, TESTNET_FACTORY_ID } from "@bellguard/sdk";
import { ArrowUpRight } from "lucide-react";

interface FooterLink {
  label: string;
  href: string;
  external?: boolean;
}

interface FooterColumn {
  heading: string;
  links: FooterLink[];
}

const SMOKE_ACCOUNT_ID = "CD7NUIG4J66G4SFTX435PKSWUUMI64P3PWWTDB2P5ZD2W6BTZSLKVDN7";
const SMOKE_FREEZE_TX = "195bcfc30ac29a628d55c4adaf4ae779dad2c85e82dce94cd0876c6835c4b737";

const FOOTER_COLUMNS: FooterColumn[] = [
  {
    heading: "Protocol 30",
    links: [
      {
        label: "Stellar Testnet RPC",
        href: "https://soroban-testnet.stellar.org",
        external: true,
      },
      {
        label: "Stellar Expert Testnet",
        href: "https://stellar.expert/explorer/testnet",
        external: true,
      },
      {
        label: "NIST FIPS 204 (ML-DSA)",
        href: "https://csrc.nist.gov/pubs/fips/204/final",
        external: true,
      },
      {
        label: "Stellar Developers",
        href: "https://developers.stellar.org",
        external: true,
      },
    ],
  },
  {
    heading: "Contracts",
    links: [
      {
        label: "bellguard-factory",
        href: `https://stellar.expert/explorer/testnet/contract/${TESTNET_FACTORY_ID}`,
        external: true,
      },
      {
        label: "busd-token (SEP-41)",
        href: `https://stellar.expert/explorer/testnet/contract/${TESTNET_BUSD_ID}`,
        external: true,
      },
      {
        label: "Smoke Smart Account",
        href: `https://stellar.expert/explorer/testnet/contract/${SMOKE_ACCOUNT_ID}`,
        external: true,
      },
      {
        label: "ML-DSA-65 Freeze Proof",
        href: `https://stellar.expert/explorer/testnet/tx/${SMOKE_FREEZE_TX}`,
        external: true,
      },
    ],
  },
  {
    heading: "Workbench",
    links: [
      { label: "Quantum Vault Setup", href: "#vault-setup" },
      { label: "Delegated Agent Policy", href: "#agent-policy" },
      { label: "Live Attack Bench", href: "#attack-bench" },
      { label: "Testnet Receipt Log", href: "#receipts" },
    ],
  },
  {
    heading: "SDK & Payments",
    links: [
      { label: "Live LLM Tester", href: "#live-llm" },
      { label: "On-Chain PQ Status", href: "#pq-status" },
      {
        label: "@stellar/mpp Specification",
        href: "https://github.com/stellar",
        external: true,
      },
      {
        label: "Freighter / Varial Wallet",
        href: "https://www.freighter.app",
        external: true,
      },
    ],
  },
  {
    heading: "Security",
    links: [
      { label: "Zero Classical Admin", href: "#pq-status" },
      { label: "Browser-Local Signing", href: "#vault-setup" },
      { label: "AES-256-GCM Backup", href: "#vault-setup" },
      { label: "Emergency Freeze Switch", href: "#pq-status" },
    ],
  },
];

export function Footer() {
  return (
    <footer className="section-wide footer-wrapper">
      <div className="footer-grid">
        {FOOTER_COLUMNS.map((col) => (
          <div className="footer-col" key={col.heading}>
            <div className="footer-group">
              <h3 className="footer-heading">{col.heading}</h3>
              <ul className="footer-list">
                {col.links.map((link) => (
                  <li key={link.label}>
                    <a
                      href={link.href}
                      className="footer-link"
                      target={link.external ? "_blank" : undefined}
                      rel={link.external ? "noopener noreferrer" : undefined}
                    >
                      <span>{link.label}</span>
                      {link.external && (
                        <ArrowUpRight
                          size={13}
                          strokeWidth={1.75}
                          className="footer-ext-arrow"
                          aria-hidden="true"
                        />
                      )}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ))}
      </div>

      <p className="footer-copyright">
        BellGuard · Post-Quantum Smart Accounts on Stellar Protocol 30 Testnet (FIPS 204 ML-DSA-65 +
        @stellar/mpp).
      </p>

      <div className="footer-giant-wordmark" aria-hidden="true">
        <svg viewBox="0 0 1200 185" preserveAspectRatio="xMidYMax meet">
          <defs>
            <linearGradient id="bellguardWordmarkFade" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#8a8a8a" stopOpacity="0.42" />
              <stop offset="68%" stopColor="#b8b8b8" stopOpacity="0.16" />
              <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
            </linearGradient>
          </defs>
          <text
            x="50%"
            y="162"
            textAnchor="middle"
            fill="url(#bellguardWordmarkFade)"
            fontFamily="var(--font-space-grotesk), Space Grotesk, sans-serif"
            fontWeight="700"
            fontSize="152"
            letterSpacing="0.12em"
          >
            BELLGUARD
          </text>
        </svg>
      </div>
    </footer>
  );
}
