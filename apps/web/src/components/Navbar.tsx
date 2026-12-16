"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, Menu, Radio, X } from "lucide-react";

interface NavbarProps {
  hasVault: boolean;
  frozen: boolean;
}

const NAV_LINKS = [
  { label: "Workbench", href: "#vault-setup" },
  { label: "Agent Policy", href: "#agent-policy" },
  { label: "Attack Bench", href: "#attack-bench" },
  { label: "Live LLM", href: "#live-llm" },
] as const;

export function Navbar({ hasVault, frozen }: NavbarProps) {
  const [hidden, setHidden] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const lastScrollY = useRef(0);
  const navRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const onScroll = () => {
      const currentY = window.scrollY;
      setScrolled(currentY > 8);

      if (currentY > 120 && currentY > lastScrollY.current + 6) {
        setHidden(true);
      } else if (currentY < lastScrollY.current - 6 || currentY <= 40) {
        setHidden(false);
      }
      lastScrollY.current = currentY;
    };

    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setMobileOpen(false);
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, []);

  const secondaryLabel = hasVault
    ? frozen
      ? "Vault Frozen"
      : "Testnet Live"
    : "Testnet Status";

  return (
    <header className="nav-sticky-wrapper" ref={navRef}>
      <div
        className={`nav-bar${scrolled ? " is-scrolled" : ""}${
          hidden && !mobileOpen ? " is-hidden" : ""
        }`}
      >
        <div className="section-wide nav-container">
          <div className="nav-brand">
            <a href="#top" className="brand-wordmark" aria-label="BellGuard home">
              BELLGUARD
            </a>
          </div>

          <nav className="nav-menu" aria-label="Primary navigation">
            {NAV_LINKS.map((item) => (
              <a key={item.href} href={item.href} className="nav-trigger">
                {item.label}
              </a>
            ))}
          </nav>

          <div className="nav-actions">
            <a href="#pq-status" className="btn btn-secondary">
              <Radio size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{secondaryLabel}</span>
            </a>
            <a href={hasVault ? "#attack-bench" : "#vault-setup"} className="btn btn-primary">
              <span>{hasVault ? "Run Attack Bench" : "Launch Vault"}</span>
              <ArrowUpRight size={15} strokeWidth={1.75} aria-hidden="true" />
            </a>
          </div>

          <button
            type="button"
            className="nav-mobile-toggle"
            aria-label={mobileOpen ? "Close menu" : "Open menu"}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
          >
            {mobileOpen ? (
              <X size={18} strokeWidth={1.75} aria-hidden="true" />
            ) : (
              <Menu size={18} strokeWidth={1.75} aria-hidden="true" />
            )}
          </button>
        </div>

        <div className={`nav-mobile-drawer${mobileOpen ? " is-open" : ""}`}>
          <div className="nav-mobile-list">
            {NAV_LINKS.map((item) => (
              <a
                key={item.href}
                href={item.href}
                className="nav-mobile-link"
                onClick={() => setMobileOpen(false)}
              >
                {item.label}
              </a>
            ))}
            <div className="nav-mobile-actions">
              <a
                href="#pq-status"
                className="btn btn-secondary"
                onClick={() => setMobileOpen(false)}
              >
                <Radio size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{secondaryLabel}</span>
              </a>
              <a
                href={hasVault ? "#attack-bench" : "#vault-setup"}
                className="btn btn-primary"
                onClick={() => setMobileOpen(false)}
              >
                <span>{hasVault ? "Run Attack Bench" : "Launch Vault"}</span>
                <ArrowUpRight size={15} strokeWidth={1.75} aria-hidden="true" />
              </a>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
