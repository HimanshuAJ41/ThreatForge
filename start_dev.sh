#!/bin/bash
# ThreatForge Development Startup Script

set -e

echo "═══════════════════════════════════════════════════"
echo "     ThreatForge Development Environment"
echo "═══════════════════════════════════════════════════"

# Check for .env
if [ ! -f .env ]; then
    echo "Creating .env from .env.example..."
    cp .env.example .env
    echo "⚠️  Please edit .env with your API keys before continuing"
fi

# Start services
echo "Starting Docker services (Redis, Neo4j)..."
docker compose up -d redis neo4j

# Wait for services
echo "Waiting for services to be ready..."
sleep 5

# Initialize Neo4j schema
echo "Initializing Neo4j schema..."
docker compose exec -T neo4j cypher-shell -u neo4j -p threatforge123 "
CREATE CONSTRAINT hash_unique IF NOT EXISTS FOR (h:Hash) REQUIRE h.value IS UNIQUE;
CREATE CONSTRAINT ip_unique IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE;
CREATE CONSTRAINT domain_unique IF NOT EXISTS FOR (d:Domain) REQUIRE d.name IS UNIQUE;
CREATE CONSTRAINT url_unique IF NOT EXISTS FOR (u:URL) REQUIRE u.value IS UNIQUE;
"

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Services ready! Start backend and frontend:"
echo "═══════════════════════════════════════════════════"
echo ""
echo "Terminal 1 - Backend:"
echo "  cd backend && python -m venv venv && source venv/bin/activate"
echo "  pip install -r requirements.txt"
echo "  python ../run_backend.py"
echo ""
echo "Terminal 2 - Celery Worker:"
echo "  cd backend && source venv/bin/activate"
echo "  celery -A celery_worker worker --loglevel=info"
echo ""
echo "Terminal 3 - Frontend:"
echo "  cd frontend && npm install && npm run dev"
echo ""
echo "═══════════════════════════════════════════════════"
echo "  Access Points:"
echo "  • Frontend:  http://localhost:3000"
echo "  • Backend:   http://localhost:5000"
echo "  • Neo4j:     http://localhost:7474 (neo4j/threatforge123)"
echo "═══════════════════════════════════════════════════"