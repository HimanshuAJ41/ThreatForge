"""Neo4j schema initialization - constraints and indexes."""
from neo4j import GraphDatabase
from config import get_settings


def init_neo4j_schema():
    """Initialize Neo4j schema with constraints and indexes."""
    settings = get_settings()
    driver = GraphDatabase.driver(
        settings.NEO4J_URI,
        auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
    )

    statements = [
        # Constraints
        "CREATE CONSTRAINT hash_unique IF NOT EXISTS FOR (h:Hash) REQUIRE h.value IS UNIQUE",
        "CREATE CONSTRAINT ip_unique IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE",
        "CREATE CONSTRAINT domain_unique IF NOT EXISTS FOR (d:Domain) REQUIRE d.name IS UNIQUE",
        "CREATE CONSTRAINT url_unique IF NOT EXISTS FOR (u:URL) REQUIRE u.value IS UNIQUE",
        "CREATE CONSTRAINT registry_unique IF NOT EXISTS FOR (r:RegistryKey) REQUIRE r.key IS UNIQUE",
        "CREATE CONSTRAINT yara_unique IF NOT EXISTS FOR (y:YARARule) REQUIRE y.name IS UNIQUE",

        # Indexes
        "CREATE INDEX hash_filename IF NOT EXISTS FOR (h:Hash) ON (h.filename)",
        "CREATE INDEX ip_address IF NOT EXISTS FOR (i:IP) ON (i.address)",
        "CREATE INDEX domain_name IF NOT EXISTS FOR (d:Domain) ON (d.name)",
    ]

    with driver.session() as session:
        for stmt in statements:
            try:
                session.run(stmt)
                print(f"[Neo4j] Executed: {stmt}")
            except Exception as e:
                print(f"[Neo4j] Warning: {e}")

    driver.close()
    print("[Neo4j] Schema initialization complete")


if __name__ == "__main__":
    init_neo4j_schema()