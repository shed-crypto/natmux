import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { uk } from "./locales/uk";
import { en, type TranslationKey } from "./locales/en";

export const SUPPORTED_LOCALES = [
  { code: "uk", label: "UA" },
  { code: "en", label: "EN" },
] as const;

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]["code"];

const DICTIONARIES: Record<LocaleCode, Record<TranslationKey, string>> = {
  uk,
  en,
};

const STORAGE_KEY = "natmux-locale";

function normalizeLocale(raw: string | null): LocaleCode {
  return raw === "en" ? "en" : "uk";
}

interface I18nContextValue {
  locale: LocaleCode;
  setLocale: (next: LocaleCode) => void;
  cycleLocale: () => void;
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<LocaleCode>(() =>
    normalizeLocale(localStorage.getItem(STORAGE_KEY)),
  );

  useEffect(() => {
    document.documentElement.lang = locale;
    localStorage.setItem(STORAGE_KEY, locale);
  }, [locale]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        setLocaleState(normalizeLocale(e.newValue));
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setLocale = useCallback((next: LocaleCode) => {
    setLocaleState(next);
  }, []);

  const cycleLocale = useCallback(() => {
    setLocaleState((cur) => {
      const idx = SUPPORTED_LOCALES.findIndex((l) => l.code === cur);
      return SUPPORTED_LOCALES[(idx + 1) % SUPPORTED_LOCALES.length].code;
    });
  }, []);

  const t = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>) => {
      let text = DICTIONARIES[locale]?.[key] ?? DICTIONARIES.uk[key] ?? key;
      if (vars) {
        for (const [k, v] of Object.entries(vars)) {
          text = text.replaceAll(`{${k}}`, String(v));
        }
      }
      return text;
    },
    [locale],
  );

  return (
    <I18nContext.Provider value={{ locale, setLocale, cycleLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return ctx;
}
