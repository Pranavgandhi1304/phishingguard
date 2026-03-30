#!/bin/bash

# PhishingGuard Deployment Script
# This script deploys the smart contract and sets up the full application

set -e

echo "🛡️ PhishingGuard - Full Deployment Script"
echo "=========================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if required tools are installed
check_dependencies() {
    print_status "Checking dependencies..."

    if ! command -v node &> /dev/null; then
        print_error "Node.js is not installed. Please install Node.js 16+"
        exit 1
    fi

    if ! command -v npm &> /dev/null; then
        print_error "npm is not installed. Please install npm"
        exit 1
    fi

    if ! command -v python3 &> /dev/null; then
        print_error "Python 3 is not installed. Please install Python 3.8+"
        exit 1
    fi

    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed. Please install Docker"
        exit 1
    fi

    if ! command -v docker-compose &> /dev/null; then
        print_error "Docker Compose is not installed. Please install Docker Compose"
        exit 1
    fi

    print_success "All dependencies are installed"
}

# Setup environment variables
setup_env() {
    print_status "Setting up environment variables..."

    # Backend .env
    if [ ! -f "backend/.env" ]; then
        cat > backend/.env << EOF
# Django Configuration
DEBUG=True
DJANGO_SECRET_KEY=your-super-secret-key-change-this-in-production
ALLOWED_HOSTS=localhost,127.0.0.1

# Database
DB_NAME=phishingguard
DB_USER=postgres
DB_PASSWORD=postgres123
DB_HOST=localhost
DB_PORT=5432

# Redis
REDIS_URL=redis://localhost:6379/1

# Celery
CELERY_BROKER_URL=redis://localhost:6379/0
CELERY_RESULT_BACKEND=redis://localhost:6379/0

# Blockchain (Update with your deployed contract address)
CONTRACT_ADDRESS=0x0000000000000000000000000000000000000000
BLOCKCHAIN_RPC=https://sepolia.infura.io/v3/YOUR_PROJECT_ID
WALLET_ADDRESS=0x0000000000000000000000000000000000000000
WALLET_PRIVATE_KEY=your-private-key

# External APIs (Optional)
GSB_API_KEY=your-google-safe-browsing-api-key
VIRUSTOTAL_API_KEY=your-virustotal-api-key
EOF
        print_success "Created backend/.env"
    else
        print_warning "backend/.env already exists"
    fi

    # Frontend .env
    if [ ! -f "frontend/.env" ]; then
        cat > frontend/.env << EOF
REACT_APP_API_URL=http://localhost:8000
EOF
        print_success "Created frontend/.env"
    else
        print_warning "frontend/.env already exists"
    fi
}

# Deploy smart contract
deploy_contract() {
    print_status "Deploying smart contract..."

    cd contracts/solidity

    # Install dependencies if needed
    if [ ! -d "node_modules" ]; then
        print_status "Installing contract dependencies..."
        npm install
    fi

    # Deploy to local network (Ganache)
    print_status "Starting local blockchain (Ganache)..."
    docker run -d --name phishingguard-ganache -p 8545:8545 trufflesuite/ganache:latest --deterministic --gasLimit 8000000

    # Wait for Ganache to start
    sleep 5

    print_status "Deploying contract..."
    npx hardhat run scripts/deploy.js --network localhost

    # Get contract address from deployment
    if [ -f "deployment-info.json" ]; then
        CONTRACT_ADDRESS=$(jq -r '.address' deployment-info.json)
        print_success "Contract deployed at: $CONTRACT_ADDRESS"

        # Update backend .env
        sed -i.bak "s/CONTRACT_ADDRESS=.*/CONTRACT_ADDRESS=$CONTRACT_ADDRESS/" ../backend/.env
        sed -i.bak "s/BLOCKCHAIN_RPC=.*/BLOCKCHAIN_RPC=http:\/\/localhost:8545/" ../backend/.env

        print_success "Updated backend/.env with contract address"
    else
        print_error "Contract deployment failed - no deployment-info.json found"
        exit 1
    fi

    cd ../..
}

# Setup backend
setup_backend() {
    print_status "Setting up backend..."

    cd backend

    # Create virtual environment
    if [ ! -d "venv" ]; then
        python3 -m venv venv
        print_success "Created virtual environment"
    fi

    # Activate virtual environment and install dependencies
    source venv/bin/activate
    pip install -r requirements.txt
    print_success "Installed Python dependencies"

    # Run migrations
    python manage.py migrate
    print_success "Ran database migrations"

    # Create superuser (optional)
    echo "from django.contrib.auth.models import User; User.objects.create_superuser('admin', 'admin@example.com', 'admin123') if not User.objects.filter(username='admin').exists() else None" | python manage.py shell

    cd ..
}

# Setup frontend
setup_frontend() {
    print_status "Setting up frontend..."

    cd frontend

    # Install dependencies
    npm install
    print_success "Installed Node.js dependencies"

    cd ..
}

# Build and run with Docker Compose
start_services() {
    print_status "Starting all services with Docker Compose..."

    # Stop any existing containers
    docker-compose down

    # Start services
    docker-compose up -d

    print_success "Services started successfully"
    print_status "Waiting for services to be ready..."

    # Wait for backend to be ready
    sleep 10

    # Check if services are running
    if docker-compose ps | grep -q "Up"; then
        print_success "All services are running!"
    else
        print_error "Some services failed to start"
        docker-compose logs
        exit 1
    fi
}

# Train ML model (optional)
train_model() {
    print_status "Training ML model..."

    cd backend

    source venv/bin/activate

    # Run training script (you'll need to create this)
    if [ -f "train_model.py" ]; then
        python train_model.py
        print_success "ML model trained"
    else
        print_warning "No training script found. You'll need to train the model manually."
    fi

    cd ..
}

# Main deployment flow
main() {
    check_dependencies
    setup_env
    deploy_contract
    setup_backend
    setup_frontend
    start_services
    train_model

    echo ""
    echo "🎉 Deployment completed successfully!"
    echo ""
    echo "Access your application at:"
    echo "  Frontend: http://localhost:3000"
    echo "  Backend API: http://localhost:8000"
    echo "  Admin panel: http://localhost:8000/admin (admin/admin123)"
    echo ""
    echo "Smart contract deployed at: $CONTRACT_ADDRESS"
    echo ""
    echo "Next steps:"
    echo "1. Update your .env files with real API keys"
    echo "2. Train the ML model with real phishing data"
    echo "3. Configure validators for the smart contract"
    echo "4. Set up monitoring and logging"
}

# Run main function
main "$@"