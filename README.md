# 🛡️ PhishingGuard

Advanced URL phishing detection system combining Machine Learning and Blockchain technology for comprehensive web security.

## 🚀 Features

- **Machine Learning Detection**: Ensemble ML models (Random Forest + Gradient Boosting) with 30+ URL features
- **Blockchain Verification**: Immutable phishing reports stored on Ethereum-compatible blockchains
- **Real-time Analysis**: DNS, SSL, WHOIS, and external API integrations
- **RESTful API**: Complete API for integration with other security tools
- **Modern Frontend**: React-based dashboard with real-time scanning
- **Reputation System**: Reporter reputation and validator consensus
- **Comprehensive Logging**: Full audit trail of all scans and reports

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   React Frontend│    │  Django Backend │    │ Smart Contract  │
│                 │    │                 │    │                 │
│ - URL Scanner   │◄──►│ - ML Detection  │◄──►│ - Blacklist      │
│ - Dashboard     │    │ - API Endpoints │    │ - Reports        │
│ - Statistics    │    │ - Blockchain    │    │ - Validators     │
└─────────────────┘    │   Integration   │    └─────────────────┘
                       └─────────────────┘
```

## 📋 Requirements

- Python 3.8+
- Node.js 16+
- PostgreSQL
- Redis
- Docker & Docker Compose
- Ethereum-compatible blockchain (local/testnet/mainnet)

## 🛠️ Quick Start

### 1. Clone and Setup

```bash
git clone <repository-url>
cd phishingguard
chmod +x deploy.sh
```

### 2. One-Command Deployment

```bash
./deploy.sh
```

This will:
- Deploy the smart contract to local blockchain
- Setup PostgreSQL and Redis databases
- Install all dependencies
- Start all services with Docker Compose

### 3. Access the Application

- **Frontend**: http://localhost:3000
- **Backend API**: http://localhost:8000
- **Admin Panel**: http://localhost:8000/admin (admin/admin123)

## 🔧 Manual Setup (Alternative)

### Backend Setup

```bash
cd backend
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
```

### Frontend Setup

```bash
cd frontend
npm install
npm start
```

### Smart Contract Deployment

```bash
cd contracts/solidity
npm install
npx hardhat run scripts/deploy.js --network localhost
```

## ⚙️ Configuration

### Environment Variables

Create `.env` files in `backend/` and `frontend/` directories:

#### Backend (.env)
```env
# Django
DEBUG=True
DJANGO_SECRET_KEY=your-secret-key
ALLOWED_HOSTS=localhost,127.0.0.1

# Database
DB_NAME=phishingguard
DB_USER=postgres
DB_PASSWORD=postgres123
DB_HOST=localhost
DB_PORT=5432

# Redis
REDIS_URL=redis://localhost:6379/1

# Blockchain
CONTRACT_ADDRESS=0x...
BLOCKCHAIN_RPC=https://sepolia.infura.io/v3/YOUR_PROJECT_ID
WALLET_ADDRESS=0x...
WALLET_PRIVATE_KEY=your-private-key

# External APIs (Optional)
GSB_API_KEY=your-google-safe-browsing-key
VIRUSTOTAL_API_KEY=your-virustotal-key
```

#### Frontend (.env)
```env
REACT_APP_API_URL=http://localhost:8000
```

## 📡 API Endpoints

### URL Scanning
- `POST /api/v1/scan/scan/` - Scan URL for phishing
- `GET /api/v1/scan/stats/` - Get scanning statistics

### Reporting
- `POST /api/v1/report/report_phishing/` - Report phishing URL
- `GET /api/v1/report/blacklist/` - Get blockchain blacklist
- `GET /api/v1/report/my_reports/` - Get user's reports

## 🔍 ML Model Features

The system extracts 30+ features from URLs:

- **URL Structure**: Length, dots, hyphens, slashes, digits, special chars
- **Domain Analysis**: IP detection, subdomain count, suspicious TLDs
- **Security Indicators**: HTTPS usage, port detection
- **Content Analysis**: Suspicious keywords, brand impersonation
- **Entropy Calculation**: Domain randomness analysis
- **External Validation**: Google Safe Browsing, VirusTotal integration

## ⛓️ Smart Contract Functions

- `reportPhishingURL(url, domain, severity, category, evidence)` - Report phishing
- `verifyReport(urlHash)` - Validator verification
- `isBlacklisted(url)` - Check if URL is blacklisted
- `batchCheck(urls[])` - Check multiple URLs
- `removeFalsePositive(urlHash, reason)` - Remove false positives
- `addValidator(address)` - Add validator (owner only)

## 🧪 Testing

### Backend Tests
```bash
cd backend
source venv/bin/activate
python manage.py test
```

### Frontend Tests
```bash
cd frontend
npm test
```

### Contract Tests
```bash
cd contracts/solidity
npx hardhat test
```

## 🚀 Production Deployment

### 1. Update Environment Variables
- Set `DEBUG=False`
- Use production database
- Configure real blockchain network
- Set secure `DJANGO_SECRET_KEY`

### 2. Build and Deploy
```bash
# Build frontend
cd frontend
npm run build

# Use production Docker Compose
docker-compose -f docker-compose.prod.yml up -d
```

### 3. SSL Configuration
Configure SSL certificates for HTTPS in production.

## 📊 Monitoring

- **Logs**: All services log to Docker containers
- **Metrics**: Django admin provides scan statistics
- **Blockchain**: Monitor contract events on blockchain explorer

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

