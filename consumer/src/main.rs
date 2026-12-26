//! A crate outside the package: what a consumer needs is public.

use leakmask::{Category, RuleError, Scanner, SecretsFound};

fn store(scanner: &Scanner, message: &str) -> Result<String, SecretsFound> {
    scanner.reject(message)?;
    Ok(message.to_string())
}

fn main() -> Result<(), RuleError> {
    let scanner = Scanner::builder()
        .rules_toml("[[rules]]\nid = \"acme-key\"\nregex = 'acme_[0-9a-f]{12}'")
        .build()?;

    let message = "ключ acme_0123456789ab и password=abcdefgh";
    let scan = scanner.scan(message);
    let categories: Vec<Category> = scan.findings().iter().map(|f| f.category).collect();
    assert_eq!(categories, [Category::Custom, Category::NamedCredential]);
    assert_eq!(scan.redact("****"), "ключ **** и password=****");

    assert!(store(&scanner, message).is_err());
    assert!(store(&scanner, "Добрый день!").is_ok());
    Ok(())
}
