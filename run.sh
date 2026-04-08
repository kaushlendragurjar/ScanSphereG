#!/bin/bash

# ScanSphareG Development Server Startup Script

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  ScanSphareG - Threat Intelligence    ${NC}"
echo -e "${GREEN}========================================${NC}"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo -e "${YELLOW}Creating virtual environment...${NC}"
    python3 -m venv venv
fi

# Activate virtual environment
echo -e "${YELLOW}Activating virtual environment...${NC}"
source venv/bin/activate

# Install/update dependencies
echo -e "${YELLOW}Installing dependencies...${NC}"
pip install -r requirements.txt --quiet

# Check if .env exists
if [ ! -f ".env" ]; then
    echo -e "${RED}Warning: .env file not found!${NC}"
    echo -e "${YELLOW}Please create .env file with your configuration.${NC}"
    echo -e "${YELLOW}See .env.example for reference.${NC}"
    exit 1
fi

# Check if MySQL is running (macOS)
if command -v mysql &> /dev/null; then
    if ! pgrep -x "mysqld" > /dev/null; then
        echo -e "${YELLOW}Starting MySQL...${NC}"
        brew services start mysql 2>/dev/null || echo -e "${RED}Please start MySQL manually${NC}"
    fi
fi

# Create logs directory if not exists
mkdir -p logs

# Export Flask environment variables
export FLASK_APP=app.py
export FLASK_ENV=development

echo ""
echo -e "${GREEN}Starting development server...${NC}"
echo -e "${GREEN}Access the application at: http://127.0.0.1:5000${NC}"
echo ""

# Run the application
python app.py
