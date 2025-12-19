//! Application state management

use crate::config::{Config, TsaAlgorithmConfig};
use ts_responder::{TSResponder, HashAlgorithm};
use std::sync::Arc;
use anyhow::{Context, Result};

/// Shared application state
#[derive(Clone)]
pub struct AppState {
    /// SHA1 timestamp responder (optional)
    pub sha1_responder: Option<Arc<TSResponder>>,
    /// SHA256 timestamp responder (optional)
    pub sha256_responder: Option<Arc<TSResponder>>,
    /// Application configuration
    pub config: Arc<Config>,
}

impl AppState {
    /// Create new application state from configuration
    pub fn new(config: Config) -> Result<Self> {
        tracing::info!("Initializing application state");
        
        // Load SHA1 responder if enabled
        let sha1_responder = if let Some(cfg) = &config.tsa.sha1 {
            if cfg.enabled {
                tracing::info!("Loading SHA1 TSA certificate and key");
                Some(Arc::new(Self::load_responder(cfg, HashAlgorithm::SHA1)?))
            } else {
                tracing::info!("SHA1 TSA is disabled");
                None
            }
        } else {
            tracing::info!("SHA1 TSA is not configured");
            None
        };
        
        // Load SHA256 responder if enabled
        let sha256_responder = if let Some(cfg) = &config.tsa.sha256 {
            if cfg.enabled {
                tracing::info!("Loading SHA256 TSA certificate and key");
                Some(Arc::new(Self::load_responder(cfg, HashAlgorithm::SHA256)?))
            } else {
                tracing::info!("SHA256 TSA is disabled");
                None
            }
        } else {
            tracing::info!("SHA256 TSA is not configured");
            None
        };
        
        // Log enabled algorithms
        let mut enabled_algs = Vec::new();
        if sha1_responder.is_some() {
            enabled_algs.push("SHA1");
        }
        if sha256_responder.is_some() {
            enabled_algs.push("SHA256");
        }
        
        tracing::info!(
            algorithms = enabled_algs.join(", "),
            "Application state initialized"
        );
        
        Ok(Self {
            sha1_responder,
            sha256_responder,
            config: Arc::new(config),
        })
    }
    
    /// Load a TSResponder from configuration
    fn load_responder(cfg: &TsaAlgorithmConfig, hash_alg: HashAlgorithm) -> Result<TSResponder> {
        // Read certificate file
        let cert_data = std::fs::read(&cfg.cert_path)
            .with_context(|| format!("Failed to read certificate: {}", cfg.cert_path))?;
        
        // Read private key file
        let key_data = std::fs::read(&cfg.key_path)
            .with_context(|| format!("Failed to read private key: {}", cfg.key_path))?;
        
        // Create TSResponder
        TSResponder::new(&cert_data, &key_data, hash_alg)
            .with_context(|| format!("Failed to create {:?} TSResponder", hash_alg))
    }
    
    /// Get the responder for a specific hash algorithm
    pub fn get_responder(&self, alg: HashAlgorithm) -> Option<&Arc<TSResponder>> {
        match alg {
            HashAlgorithm::SHA1 => self.sha1_responder.as_ref(),
            HashAlgorithm::SHA256 => self.sha256_responder.as_ref(),
        }
    }
    
    /// Check if a hash algorithm is supported
    pub fn is_algorithm_supported(&self, alg: HashAlgorithm) -> bool {
        self.get_responder(alg).is_some()
    }
    
    /// Get list of supported algorithms
    pub fn supported_algorithms(&self) -> Vec<HashAlgorithm> {
        let mut algs = Vec::new();
        if self.sha1_responder.is_some() {
            algs.push(HashAlgorithm::SHA1);
        }
        if self.sha256_responder.is_some() {
            algs.push(HashAlgorithm::SHA256);
        }
        algs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TsaConfig;
    
    #[test]
    fn test_supported_algorithms_empty() {
        let config = Config {
            server: Default::default(),
            tsa: TsaConfig {
                sha1: None,
                sha256: None,
            },
            logging: Default::default(),
        };
        
        // This should fail validation, but we can test the state logic
        let state = AppState {
            sha1_responder: None,
            sha256_responder: None,
            config: Arc::new(config),
        };
        
        assert_eq!(state.supported_algorithms().len(), 0);
        assert!(!state.is_algorithm_supported(HashAlgorithm::SHA1));
        assert!(!state.is_algorithm_supported(HashAlgorithm::SHA256));
    }
}
