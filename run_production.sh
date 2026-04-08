#!/bin/bash

# ScanSphareG Production Server Startup Script

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  ScanSphareG - Production Server      ${NC}"
echo -e "${GREEN}========================================${NC}"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo -e "${RED}Error: Virtual environment not found!${NC}"
    echo -e "${YELLOW}Run ./run.sh first to set up the environment.${NC}"
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Check if .env exists
if [ ! -f ".env" ]; then
    echo -e "${RED}Error: .env file not found!${NC}"
    exit 1
fi

# Set production environment
export FLASK_ENV=production

# Create logs directory
mkdir -p logs

echo ""
echo -e "${GREEN}Starting Gunicorn production server...${NC}"
echo -e "${GREEN}Server running on: http://127.0.0.1:8000${NC}"
echo ""

# Run with Gunicorn
gunicorn -c gunicorn.conf.py "app:create_app('production')"
