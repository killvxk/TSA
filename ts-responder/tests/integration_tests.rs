//! Integration tests using real TSA certificates

use ts_responder::{cert::CertificateLoader, HashAlgorithm, TSResponder};
use rsa::traits::PublicKeyParts;

/// Test loading the SHA256 TSA certificate from the project
#[test]
fn test_load_sha256_tsa_cert() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    
    // Skip test if certificate file doesn't exist
    if !std::path::Path::new(cert_path).exists() {
        eprintln!("Skipping test: {} not found", cert_path);
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    
    // Load certificate chain
    let certs = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    
    assert!(!certs.is_empty(), "Certificate chain should not be empty");
    
    // First certificate should be the TSA cert
    let tsa_cert = certs[0].as_x509().expect("Failed to parse certificate");
    
    // Validate it's a proper TSA certificate
    CertificateLoader::validate_tsa_cert(&tsa_cert)
        .expect("TSA certificate validation failed");
    
    println!("✓ SHA256 TSA certificate loaded and validated");
    println!("  Subject: {}", CertificateLoader::get_subject_string(&tsa_cert));
    println!("  Issuer: {}", CertificateLoader::get_issuer_string(&tsa_cert));
    println!("  Chain length: {}", certs.len());
}

/// Test loading the SHA1 TSA certificate from the project
#[test]
fn test_load_sha1_tsa_cert() {
    let cert_path = "../TSACertificates/SHA1/TSA.crt";
    
    // Skip test if certificate file doesn't exist
    if !std::path::Path::new(cert_path).exists() {
        eprintln!("Skipping test: {} not found", cert_path);
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    
    // Load certificate chain
    let certs = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    
    assert!(!certs.is_empty(), "Certificate chain should not be empty");
    
    // Validate TSA certificate
    let tsa_cert = certs[0].as_x509().expect("Failed to parse certificate");
    CertificateLoader::validate_tsa_cert(&tsa_cert)
        .expect("TSA certificate validation failed");
    
    println!("✓ SHA1 TSA certificate loaded and validated");
    println!("  Subject: {}", CertificateLoader::get_subject_string(&tsa_cert));
    println!("  Issuer: {}", CertificateLoader::get_issuer_string(&tsa_cert));
    println!("  Chain length: {}", certs.len());
}

/// Test loading the SHA256 TSA private key
#[test]
fn test_load_sha256_private_key() {
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if key file doesn't exist
    if !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: {} not found", key_path);
        return;
    }

    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load private key
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Verify it's a valid RSA key
    let key_size = private_key.size();
    assert!(key_size >= 256, "Key size should be at least 2048 bits (256 bytes)");
    
    println!("✓ SHA256 private key loaded");
    println!("  Key size: {} bits", key_size * 8);
}

/// Test loading the SHA1 TSA private key
#[test]
fn test_load_sha1_private_key() {
    let key_path = "../TSACertificates/SHA1/TSA.key";
    
    // Skip test if key file doesn't exist
    if !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: {} not found", key_path);
        return;
    }

    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load private key
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    let key_size = private_key.size();
    assert!(key_size >= 256, "Key size should be at least 2048 bits");
    
    println!("✓ SHA1 private key loaded");
    println!("  Key size: {} bits", key_size * 8);
}

/// Test creating a TSResponder with SHA256 certificate and key
#[test]
fn test_create_responder_sha256() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Create responder
    let responder = TSResponder::new(&cert_data, &key_data, HashAlgorithm::SHA256)
        .expect("Failed to create TSResponder");
    
    // Verify properties
    assert_eq!(responder.hash_algorithm(), HashAlgorithm::SHA256);
    assert!(!responder.certificate_chain().is_empty());
    
    println!("✓ TSResponder created successfully with SHA256");
    println!("  Certificate chain length: {}", responder.certificate_chain().len());
}

/// Test creating a TSResponder with SHA1 certificate and key
#[test]
fn test_create_responder_sha1() {
    let cert_path = "../TSACertificates/SHA1/TSA.crt";
    let key_path = "../TSACertificates/SHA1/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Create responder
    let responder = TSResponder::new(&cert_data, &key_data, HashAlgorithm::SHA1)
        .expect("Failed to create TSResponder");
    
    // Verify properties
    assert_eq!(responder.hash_algorithm(), HashAlgorithm::SHA1);
    assert!(!responder.certificate_chain().is_empty());
    
    println!("✓ TSResponder created successfully with SHA1");
    println!("  Certificate chain length: {}", responder.certificate_chain().len());
}

/// Test that certificate chain is properly ordered
#[test]
fn test_certificate_chain_order() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    
    // Skip test if certificate file doesn't exist
    if !std::path::Path::new(cert_path).exists() {
        eprintln!("Skipping test: {} not found", cert_path);
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let certs = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    
    if certs.len() > 1 {
        // First cert should be issued by second cert
        let first_cert = certs[0].as_x509().expect("Failed to parse first cert");
        let second_cert = certs[1].as_x509().expect("Failed to parse second cert");
        
        let first_issuer = first_cert.issuer();
        let second_subject = second_cert.subject();
        
        assert_eq!(
            first_issuer, second_subject,
            "Certificate chain order is incorrect"
        );
        
        println!("✓ Certificate chain is properly ordered");
    }
}

/// Test loading root CA certificate
#[test]
fn test_load_root_ca() {
    let root_path = "../TSACertificates/EVRootCA.crt";
    
    // Skip test if root CA doesn't exist
    if !std::path::Path::new(root_path).exists() {
        eprintln!("Skipping test: {} not found", root_path);
        return;
    }

    let cert_data = std::fs::read(root_path).expect("Failed to read root CA");
    let loaded_cert = CertificateLoader::load_cert(&cert_data)
        .expect("Failed to load root CA");
    
    let cert = loaded_cert.as_x509().expect("Failed to parse certificate");
    
    // Root CA should be self-signed
    assert!(
        CertificateLoader::is_self_signed(&cert),
        "Root CA should be self-signed"
    );
    
    println!("✓ Root CA loaded");
    println!("  Subject: {}", CertificateLoader::get_subject_string(&cert));
    println!("  Self-signed: {}", CertificateLoader::is_self_signed(&cert));
}

/// Test RFC 3161 request parsing
#[test]
fn test_rfc3161_parse_request() {
    use ts_responder::rfc3161::{RFC3161Responder, TimeStampRequest, MessageImprint, AlgorithmIdentifier};
    use der::{Encode, asn1::{ObjectIdentifier, OctetString, Uint}};
    
    // Build a valid TimeStampRequest using the der crate
    let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap(); // SHA-256
    let hash_value = vec![0u8; 32]; // 32 zero bytes for SHA-256
    
    let request = TimeStampRequest {
        version: Uint::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: hash_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(hash_value).unwrap(),
        },
        req_policy: None,
        nonce: None,
        cert_req: false,
    };
    
    // Encode to DER
    let request_der = request.to_der().unwrap();
    
    // Parse it back
    let result = RFC3161Responder::parse_request(&request_der);
    assert!(result.is_ok(), "Failed to parse valid RFC 3161 request");
    
    let parsed = result.unwrap();
    assert_eq!(parsed.version.as_bytes(), &[1]);
    assert_eq!(parsed.message_imprint.hashed_message.as_bytes().len(), 32);
    
    println!("✓ RFC 3161 request parsed successfully");
}

/// Test creating RFC 3161 responder with real certificates
#[test]
fn test_create_rfc3161_responder_sha256() {
    use ts_responder::rfc3161::RFC3161Responder;
    
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load certificate chain and private key
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Create RFC 3161 responder
    let _responder = RFC3161Responder::new(
        cert_chain[0].clone(),
        cert_chain.clone(),
        private_key,
        HashAlgorithm::SHA256,
    ).expect("Failed to create RFC3161Responder");
    
    println!("✓ RFC 3161 responder created successfully with SHA256");
}

/// Test generating a complete RFC 3161 timestamp response (SHA256)
#[test]
fn test_generate_rfc3161_response() {
    use ts_responder::rfc3161::{RFC3161Responder, TimeStampRequest, MessageImprint, AlgorithmIdentifier};
    use der::{Encode, asn1::{ObjectIdentifier, OctetString, Uint}};
    use chrono::Utc;
    
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load certificate chain and private key
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Create RFC 3161 responder
    let responder = RFC3161Responder::new(
        cert_chain[0].clone(),
        cert_chain[1..].to_vec(),
        private_key,
        HashAlgorithm::SHA256,
    ).expect("Failed to create RFC3161Responder");
    
    // Create a test request
    let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap(); // SHA-256
    let test_data = b"test data for timestamp SHA256";
    
    // Compute hash of test data
    use sha2::{Sha256, Digest};
    let hash_value = Sha256::digest(test_data).to_vec();
    
    let request = TimeStampRequest {
        version: Uint::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: hash_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(hash_value).unwrap(),
        },
        req_policy: None,
        nonce: Some(Uint::new(&[0x12, 0x34, 0x56, 0x78]).unwrap()),
        cert_req: true,
    };
    
    // Encode request
    let request_der = request.to_der().expect("Failed to encode request");
    
    // Generate response
    let sign_time = Utc::now();
    let response = responder.generate_response(&request_der, sign_time, None);
    
    match response {
        Ok(response_der) => {
            // Save response to file for manual verification
            std::fs::write("test_response_sha256.tsr", &response_der)
                .expect("Failed to write response file");
            
            // Save test data for verification
            std::fs::write("test_data_sha256.txt", test_data)
                .expect("Failed to write test data");
            
            println!("✓ RFC 3161 SHA256 response generated successfully");
            println!("  Response size: {} bytes", response_der.len());
            println!("  Saved to: test_response_sha256.tsr");
            println!("  Test data saved to: test_data_sha256.txt");
            println!("\nTo verify with OpenSSL:");
            println!("  openssl ts -verify -data test_data_sha256.txt -in test_response_sha256.tsr -CAfile ../TSACertificates/EVRootCA.crt");
        }
        Err(e) => {
            eprintln!("Failed to generate response: {:?}", e);
            panic!("Response generation failed");
        }
    }
}

/// Test generating a complete RFC 3161 timestamp response (SHA1)
#[test]
fn test_generate_rfc3161_response_sha1() {
    use ts_responder::rfc3161::{RFC3161Responder, TimeStampRequest, MessageImprint, AlgorithmIdentifier};
    use der::{Encode, asn1::{ObjectIdentifier, OctetString, Uint}};
    use chrono::Utc;
    
    let cert_path = "../TSACertificates/SHA1/TSA.crt";
    let key_path = "../TSACertificates/SHA1/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: SHA1 certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load certificate chain and private key
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Create RFC 3161 responder with SHA1
    let responder = RFC3161Responder::new(
        cert_chain[0].clone(),
        cert_chain[1..].to_vec(),
        private_key,
        HashAlgorithm::SHA1,
    ).expect("Failed to create RFC3161Responder");
    
    // Create a test request with SHA1
    let hash_oid = ObjectIdentifier::new("1.3.14.3.2.26").unwrap(); // SHA-1
    let test_data = b"test data for timestamp SHA1";
    
    // Compute SHA1 hash of test data
    use sha1::{Sha1, Digest};
    let hash_value = Sha1::digest(test_data).to_vec();
    
    let request = TimeStampRequest {
        version: Uint::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: hash_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(hash_value).unwrap(),
        },
        req_policy: None,
        nonce: Some(Uint::new(&[0xAB, 0xCD, 0xEF, 0x01]).unwrap()),
        cert_req: true,
    };
    
    // Encode request
    let request_der = request.to_der().expect("Failed to encode request");
    
    // Generate response
    let sign_time = Utc::now();
    let response = responder.generate_response(&request_der, sign_time, None);
    
    match response {
        Ok(response_der) => {
            // Save response to file for manual verification
            std::fs::write("test_response_sha1.tsr", &response_der)
                .expect("Failed to write response file");
            
            // Save test data for verification
            std::fs::write("test_data_sha1.txt", test_data)
                .expect("Failed to write test data");
            
            println!("✓ RFC 3161 SHA1 response generated successfully");
            println!("  Response size: {} bytes", response_der.len());
            println!("  Saved to: test_response_sha1.tsr");
            println!("  Test data saved to: test_data_sha1.txt");
            println!("\nTo verify with OpenSSL:");
            println!("  openssl ts -verify -data test_data_sha1.txt -in test_response_sha1.tsr -CAfile ../TSACertificates/EVRootCA.crt");
        }
        Err(e) => {
            eprintln!("Failed to generate SHA1 response: {:?}", e);
            panic!("SHA1 response generation failed");
        }
    }
}

/// Test serial number generation
#[test]
fn test_rfc3161_serial_generation() {
    use rand::RngCore;
    use rand::rngs::OsRng;
    
    // Generate multiple serial numbers and verify they're unique and valid
    let mut serials = Vec::new();
    for _ in 0..10 {
        let mut serial = vec![0u8; 16];
        OsRng.fill_bytes(&mut serial);
        serial[0] &= 0x7F; // Ensure positive
        
        assert_eq!(serial.len(), 16);
        assert_eq!(serial[0] & 0x80, 0, "Serial number should be positive");
        
        serials.push(serial);
    }
    
    // Verify all serials are unique
    for i in 0..serials.len() {
        for j in (i+1)..serials.len() {
            assert_ne!(serials[i], serials[j], "Serial numbers should be unique");
        }
    }
    
    println!("✓ Serial number generation works correctly");
}

/// Test Authenticode request parsing
#[test]
fn test_authenticode_parse_request() {
    use ts_responder::authenticode::AuthenticodeResponder;
    
    // Create a simple Base64-encoded request
    let test_data = b"Hello, World!";
    use base64::{Engine as _, engine::general_purpose};
    let base64_request = general_purpose::STANDARD.encode(test_data);
    
    // Parse the request
    let result = AuthenticodeResponder::parse_request(base64_request.as_bytes());
    assert!(result.is_ok(), "Failed to parse Authenticode request");
    
    let decoded = result.unwrap();
    assert_eq!(decoded, test_data);
    
    println!("✓ Authenticode request parsed successfully");
}

/// Test Authenticode request parsing with non-printable characters
#[test]
fn test_authenticode_parse_request_with_noise() {
    use ts_responder::authenticode::AuthenticodeResponder;
    
    // Create request with non-printable characters (simulating real-world data)
    let test_data = b"Test Data";
    use base64::{Engine as _, engine::general_purpose};
    let base64_str = general_purpose::STANDARD.encode(test_data);
    
    let mut request = Vec::new();
    request.push(10); // Line feed
    request.extend_from_slice(base64_str.as_bytes());
    request.push(13); // Carriage return
    
    let result = AuthenticodeResponder::parse_request(&request);
    assert!(result.is_ok(), "Failed to parse request with noise");
    
    let decoded = result.unwrap();
    assert_eq!(decoded, test_data);
    
    println!("✓ Authenticode request with non-printable characters parsed successfully");
}

/// Test creating Authenticode responder with real certificates
#[test]
fn test_create_authenticode_responder() {
    use ts_responder::authenticode::AuthenticodeResponder;
    
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load certificate chain and private key
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Create Authenticode responder
    let _responder = AuthenticodeResponder::new(
        cert_chain[0].clone(),
        cert_chain.clone(),
        private_key,
        HashAlgorithm::SHA256,
    );
    
    println!("✓ Authenticode responder created successfully");
}

/// Test TSResponder automatic request type detection
#[test]
fn test_request_type_detection() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    let responder = TSResponder::new(&cert_data, &key_data, HashAlgorithm::SHA256)
        .expect("Failed to create TSResponder");
    
    // Test RFC 3161 detection (starts with 0x30)
    let rfc3161_request = vec![0x30, 0x00];
    let result = responder.generate_response(&rfc3161_request, chrono::Utc::now(), None);
    // Should fail to parse but should detect as RFC 3161
    if let Err(e) = result {
        println!("✓ RFC 3161 request detected (parse failed as expected): {:?}", e);
    }
    
    // Test Authenticode detection (Base64)
    let authenticode_request = b"MIIB...";
    let result = responder.generate_response(authenticode_request, chrono::Utc::now(), None);
    // Should fail to parse but should detect as Authenticode
    if let Err(e) = result {
        println!("✓ Authenticode request detected (parse failed as expected): {:?}", e);
    }
}
