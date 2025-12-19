//! Configuration management for the timestamp server

use serde::{Deserialize, Serialize};
use std::path::Path;
use anyhow::{Context, Result};

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Host to bind to (e.g., "127.0.0.1" or "0.0.0.0")
    pub host: String,
    /// Port to listen on
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 80,
        }
    }
}

/// TSA algorithm-specific configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsaAlgorithmConfig {
    /// Whether this algorithm is enabled
    pub enabled: bool,
    /// Path to the certificate file
    pub cert_path: String,
    /// Path to the private key file
    pub key_path: String,
}

/// TSA configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsaConfig {
    /// SHA1 configuration (optional, for compatibility)
    pub sha1: Option<TsaAlgorithmConfig>,
    /// SHA256 configuration (recommended)
    pub sha256: Option<TsaAlgorithmConfig>,
}

impl Default for TsaConfig {
    fn default() -> Self {
        Self {
            sha1: None,
            sha256: Some(TsaAlgorithmConfig {
                enabled: true,
                cert_path: "../TSACertificates/SHA256/TSA.crt".to_string(),
                key_path: "../TSACertificates/SHA256/TSA.key".to_string(),
            }),
        }
    }
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level (trace, debug, info, warn, error)
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

/// Complete application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Server configuration
    #[serde(default)]
    pub server: ServerConfig,
    /// TSA configuration
    #[serde(default)]
    pub tsa: TsaConfig,
    /// Logging configuration
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            tsa: TsaConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl Config {
    /// Load configuration from a TOML file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        
        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;
        
        config.validate()?;
        
        Ok(config)
    }
    
    /// Validate the configuration
    pub fn validate(&self) -> Result<()> {
        // Validate server config
        if self.server.port == 0 {
            anyhow::bail!("Server port cannot be 0");
        }
        
        // Validate TSA config - at least one algorithm must be enabled
        let sha1_enabled = self.tsa.sha1.as_ref().map(|c| c.enabled).unwrap_or(false);
        let sha256_enabled = self.tsa.sha256.as_ref().map(|c| c.enabled).unwrap_or(false);
        
        if !sha1_enabled && !sha256_enabled {
            anyhow::bail!("At least one TSA algorithm (SHA1 or SHA256) must be enabled");
        }
        
        // Validate SHA1 paths if enabled
        if let Some(sha1) = &self.tsa.sha1 {
            if sha1.enabled {
                self.validate_tsa_paths(&sha1.cert_path, &sha1.key_path, "SHA1")?;
            }
        }
        
        // Validate SHA256 paths if enabled
        if let Some(sha256) = &self.tsa.sha256 {
            if sha256.enabled {
                self.validate_tsa_paths(&sha256.cert_path, &sha256.key_path, "SHA256")?;
            }
        }
        
        Ok(())
    }
    
    /// Validate TSA certificate and key paths
    fn validate_tsa_paths(&self, cert_path: &str, key_path: &str, algorithm: &str) -> Result<()> {
        if !Path::new(cert_path).exists() {
            anyhow::bail!("{} certificate file not found: {}", algorithm, cert_path);
        }
        
        if !Path::new(key_path).exists() {
            anyhow::bail!("{} private key file not found: {}", algorithm, key_path);
        }
        
        Ok(())
    }
    
    /// Get the server bind address
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.server.host, self.server.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(config.server.port, 80);
        assert_eq!(config.logging.level, "info");
    }
    
    #[test]
    fn test_bind_address() {
        let config = Config::default();
        assert_eq!(config.bind_address(), "127.0.0.1:80");
    }
    
    #[test]
    fn test_validate_port_zero() {
        let mut config = Config::default();
        config.server.port = 0;
        assert!(config.validate().is_err());
    }
    
    #[test]
    fn test_validate_no_algorithms() {
        let mut config = Config::default();
        config.tsa.sha1 = None;
        config.tsa.sha256 = None;
        assert!(config.validate().is_err());
    }
    
    #[test]
    fn test_validate_sha256_disabled() {
        let mut config = Config::default();
        if let Some(sha256) = &mut config.tsa.sha256 {
            sha256.enabled = false;
        }
        // Should fail because no algorithm is enabled
        assert!(config.validate().is_err());
    }
}
