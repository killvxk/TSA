# TimeStamp Responder

RFC 3161 与 Authenticode 时间戳服务与库。

## 运行

```bash
cargo build --release
cargo run -p ts-server
```

读取工作区根目录 `config.toml`。

## 配置（config.toml）

示例（工作区根目录，需与实际文件一致）：

```toml
[server]
host = "127.0.0.1"
port = 80

[tsa.sha1]
enabled = true
cert_path = "TSACertificates/SHA1/TSA.crt"
key_path = "TSACertificates/SHA1/TSA.key"

[tsa.sha256]
enabled = true
cert_path = "TSACertificates/SHA256/TSA.crt"
key_path = "TSACertificates/SHA256/TSA.key"

[logging]
level = "info"
```

### 字段说明

- `server.host`：监听地址。
- `server.port`：监听端口。
- `tsa.sha1.enabled` / `tsa.sha256.enabled`：是否启用对应算法。
- `tsa.*.cert_path`：TSA 证书链文件，顺序必须是 TSA 证书在前、根 CA 在后。
- `tsa.*.key_path`：TSA 私钥，必须是 PKCS#1（BEGIN RSA PRIVATE KEY）。
- `logging.level`：日志级别，常用 `trace | debug | info | warn | error`。

### 示例说明

- 只启用 SHA256：将 `tsa.sha1.enabled = false`。
- 只启用 SHA1：将 `tsa.sha256.enabled = false`。

## HTTP 端点

- `POST /TSA/` RFC 3161 或 Authenticode
- `POST /TSA/:datetime` 自定义时间，格式 `yyyyMMddHHmmss`
- `GET /health`

## 测试（bat 内容）

### tests\test_rfc3161.bat
```bat
@echo off
set TSA_URL=http://127.0.0.1:80/TSA/
cd /d "%~dp0"
copy /y C:\Windows\System32\xcopy.exe test_rfc3161.exe >nul
"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe" sign /f TestCodeSigning.pfx /p test123 /fd sha1 /tr %TSA_URL% /td sha1 test_rfc3161.exe
```

### tests\test_auth_only.bat
```bat
@echo off
chcp 65001 >nul
set TSA_URL=http://127.0.0.1:80/TSA/
cd /d "%~dp0"
copy /y C:\Windows\System32\xcopy.exe test_sign.exe >nul
REM Test Authenticode /t with SHA1 file digest (traditional)
"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe" sign /f TestCodeSigning.pfx /p test123 /fd sha1 /t %TSA_URL% test_sign.exe
```

### tests\test_custom_datetime.bat
```bat
@echo off
setlocal

cd /d "%~dp0"
echo Working directory: %CD%

set SIGNTOOL=C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
set TSA_URL=http://127.0.0.1:80/TSA/20250101120000

echo.
echo ==========================================
echo Test 1: Authenticode /t (SHA1)
echo ==========================================
copy /y C:\Windows\System32\xcopy.exe test_sign_datetime.exe >nul
"%SIGNTOOL%" sign /f TestCodeSigning.pfx /p test123 /fd sha1 /t %TSA_URL% test_sign_datetime.exe
if %ERRORLEVEL% EQU 0 (
    echo [OK] Authenticode /t SHA1 successful
) else (
    echo [FAIL] Authenticode /t SHA1 failed
)

echo.
echo ==========================================
echo Test 2: Append RFC3161 /tr (SHA256)
echo ==========================================
"%SIGNTOOL%" sign /as /f TestCodeSigning.pfx /p test123 /fd sha256 /tr %TSA_URL% /td sha256 test_sign_datetime.exe
if %ERRORLEVEL% EQU 0 (
    echo [OK] RFC3161 /tr SHA256 append successful
 ) else (
    echo [FAIL] RFC3161 /tr SHA256 append failed
)

echo.
echo ==========================================
echo Verify Signature
echo ==========================================
"%SIGNTOOL%" verify /pa /v test_sign_datetime.exe

echo.
echo ==========================================
echo Test Complete
echo ==========================================

endlocal
```

### tests\run_signtool_test.bat
```bat
@echo off
setlocal

cd /d "%~dp0"
echo Working directory: %CD%

set SIGNTOOL=C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
set TSA_URL=http://127.0.0.1:80/TSA/

echo.
echo ==========================================
echo Test 1: Authenticode Timestamp (/t)
echo ==========================================
copy /y C:\Windows\System32\xcopy.exe test_sign1.exe >nul
"%SIGNTOOL%" sign /f TestCodeSigning.pfx /p test123 /fd sha256 /t %TSA_URL% test_sign1.exe
if %ERRORLEVEL% EQU 0 (
    echo [OK] Authenticode timestamp successful
) else (
    echo [FAIL] Authenticode timestamp failed
)

echo.
echo ==========================================
echo Test 2: RFC 3161 Timestamp (/tr) - SHA256
echo ==========================================
copy /y C:\Windows\System32\xcopy.exe test_sign2.exe >nul
"%SIGNTOOL%" sign /f TestCodeSigning.pfx /p test123 /fd sha256 /tr %TSA_URL% /td sha256 test_sign2.exe
if %ERRORLEVEL% EQU 0 (
    echo [OK] RFC 3161 SHA256 timestamp successful
) else (
    echo [FAIL] RFC 3161 SHA256 timestamp failed
)

echo.
echo ==========================================
echo Test 3: RFC 3161 Timestamp (/tr) - SHA1
echo ==========================================
copy /y C:\Windows\System32\xcopy.exe test_sign3.exe >nul
"%SIGNTOOL%" sign /f TestCodeSigning.pfx /p test123 /fd sha1 /tr %TSA_URL% /td sha1 test_sign3.exe
if %ERRORLEVEL% EQU 0 (
    echo [OK] RFC 3161 SHA1 timestamp successful
) else (
    echo [FAIL] RFC 3161 SHA1 timestamp failed
)

echo.
echo ==========================================
echo Test 4: Verify Signature
echo ==========================================
"%SIGNTOOL%" verify /pa /v test_sign1.exe

echo.
echo ==========================================
echo Tests Complete
echo ==========================================

endlocal
```

## TSA 证书生成与部署（Windows / Linux）

> 说明：TSA 证书必须包含 ExtendedKeyUsage=TimeStamping，且建议标记为 critical。  
> 本项目使用证书链：TSA 证书在前，Root CA 在后。

### Windows：证书生成

#### 1) 安装并准备 OpenSSL

- 安装 OpenSSL（示例路径）：`C:\Program Files\OpenSSL-Win64\bin\openssl.exe`
- 确认版本：

```bat
"C:\Program Files\OpenSSL-Win64\bin\openssl.exe" version
```

#### 2) 创建 TSA 扩展配置文件 `tsa_ext.cnf`

```ini
[ tsa_cert ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

#### 3) 生成根 CA

```bat
set OPENSSL="C:\Program Files\OpenSSL-Win64\bin\openssl.exe"

%OPENSSL% genrsa -out EVRootCA.key 4096
%OPENSSL% req -new -x509 -days 7300 -key EVRootCA.key -out EVRootCA.crt -subj "/C=CN/O=Test Root/OU=Root CA/CN=EV Root CA"
```

#### 4) 生成 TSA SHA256 证书

```bat
%OPENSSL% genrsa -out TSA_SHA256.key 2048
%OPENSSL% req -new -key TSA_SHA256.key -out TSA_SHA256.csr -subj "/C=CN/O=Test TSA/OU=TSA/CN=TSA SHA256"
%OPENSSL% x509 -req -in TSA_SHA256.csr -CA EVRootCA.crt -CAkey EVRootCA.key -CAcreateserial ^
  -out TSA_SHA256.crt -days 3650 -sha256 -extfile tsa_ext.cnf -extensions tsa_cert
```

#### 5) 生成 TSA SHA1 证书（兼容旧系统）

```bat
%OPENSSL% genrsa -out TSA_SHA1.key 2048
%OPENSSL% req -new -key TSA_SHA1.key -out TSA_SHA1.csr -subj "/C=CN/O=Test TSA/OU=TSA/CN=TSA SHA1"
%OPENSSL% x509 -req -in TSA_SHA1.csr -CA EVRootCA.crt -CAkey EVRootCA.key -CAcreateserial ^
  -out TSA_SHA1.crt -days 3650 -sha1 -extfile tsa_ext.cnf -extensions tsa_cert
```

#### 6) 生成证书链并放入目录

```bat
if not exist TSACertificates mkdir TSACertificates
if not exist TSACertificates\SHA256 mkdir TSACertificates\SHA256
if not exist TSACertificates\SHA1 mkdir TSACertificates\SHA1

copy /b TSA_SHA256.crt+EVRootCA.crt TSACertificates\SHA256\TSA.crt
copy TSA_SHA256.key TSACertificates\SHA256\TSA.key

copy /b TSA_SHA1.crt+EVRootCA.crt TSACertificates\SHA1\TSA.crt
copy TSA_SHA1.key TSACertificates\SHA1\TSA.key

copy EVRootCA.crt TSACertificates\
copy EVRootCA.key TSACertificates\
```

#### 7) 验证证书

```bat
%OPENSSL% verify -CAfile EVRootCA.crt TSACertificates\SHA256\TSA.crt
%OPENSSL% verify -CAfile EVRootCA.crt TSACertificates\SHA1\TSA.crt
%OPENSSL% x509 -in TSACertificates\SHA256\TSA.crt -noout -ext extendedKeyUsage
```

## 调试 dump

默认关闭。启用一次性 dump：

```bat
set TS_DEBUG_DUMP=1
```

## 备注

- Authenticode `/t` 的 SignedAttributes 必须 DER 排序。
- 测试证书仅用于本地验证。
### Linux：证书生成

#### 1) 安装 OpenSSL

```bash
openssl version
```

#### 2) 创建 TSA 扩展配置文件 `tsa_ext.cnf`

```ini
[ tsa_cert ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

#### 3) 生成根 CA

```bash
openssl genrsa -out EVRootCA.key 4096
openssl req -new -x509 -days 7300 -key EVRootCA.key -out EVRootCA.crt \
  -subj "/C=CN/O=Test Root/OU=Root CA/CN=EV Root CA"
```

#### 4) 生成 TSA SHA256 证书

```bash
openssl genrsa -out TSA_SHA256.key 2048
openssl req -new -key TSA_SHA256.key -out TSA_SHA256.csr \
  -subj "/C=CN/O=Test TSA/OU=TSA/CN=TSA SHA256"
openssl x509 -req -in TSA_SHA256.csr -CA EVRootCA.crt -CAkey EVRootCA.key \
  -CAcreateserial -out TSA_SHA256.crt -days 3650 -sha256 \
  -extfile tsa_ext.cnf -extensions tsa_cert
```

#### 5) 生成 TSA SHA1 证书（兼容旧系统）

```bash
openssl genrsa -out TSA_SHA1.key 2048
openssl req -new -key TSA_SHA1.key -out TSA_SHA1.csr \
  -subj "/C=CN/O=Test TSA/OU=TSA/CN=TSA SHA1"
openssl x509 -req -in TSA_SHA1.csr -CA EVRootCA.crt -CAkey EVRootCA.key \
  -CAcreateserial -out TSA_SHA1.crt -days 3650 -sha1 \
  -extfile tsa_ext.cnf -extensions tsa_cert
```

#### 6) 生成证书链并放入目录

```bash
mkdir -p TSACertificates/SHA256 TSACertificates/SHA1

cat TSA_SHA256.crt EVRootCA.crt > TSACertificates/SHA256/TSA.crt
cp TSA_SHA256.key TSACertificates/SHA256/TSA.key

cat TSA_SHA1.crt EVRootCA.crt > TSACertificates/SHA1/TSA.crt
cp TSA_SHA1.key TSACertificates/SHA1/TSA.key

cp EVRootCA.crt TSACertificates/
cp EVRootCA.key TSACertificates/
```

#### 7) 验证证书

```bash
openssl verify -CAfile EVRootCA.crt TSACertificates/SHA256/TSA.crt
openssl verify -CAfile EVRootCA.crt TSACertificates/SHA1/TSA.crt
openssl x509 -in TSACertificates/SHA256/TSA.crt -noout -ext extendedKeyUsage
```
