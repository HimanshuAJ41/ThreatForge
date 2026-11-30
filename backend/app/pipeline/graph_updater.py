"""Neo4j graph updater for IOC relationships."""
import os
from typing import Any
from datetime import datetime
from neo4j import GraphDatabase, Driver
from neo4j.time import DateTime
from config import get_settings


def _serialize_neo4j_value(value: Any) -> Any:
    """Convert Neo4j types to JSON-serializable Python types."""
    if isinstance(value, DateTime):
        return value.iso_format()
    elif isinstance(value, datetime):
        return value.isoformat()
    elif hasattr(value, 'iso_format'):  # Other Neo4j temporal types
        return value.iso_format()
    elif isinstance(value, (str, int, float, bool)) or value is None:
        return value
    elif isinstance(value, dict):
        return {k: _serialize_neo4j_value(v) for k, v in value.items()}
    elif isinstance(value, (list, tuple, set)):
        return [_serialize_neo4j_value(v) for v in value]
    else:
        return str(value)


_driver: Driver | None = None


def get_driver() -> Driver:
    """Get or create Neo4j driver."""
    global _driver
    if _driver is None:
        settings = get_settings()
        _driver = GraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
    return _driver


def close_driver():
    """Close Neo4j driver."""
    global _driver
    if _driver:
        _driver.close()
        _driver = None


class GraphUpdater:
    """Updates Neo4j graph with analysis results."""

    def __init__(self):
        self.driver = get_driver()

    def upsert_report_iocs(self, report_data: dict[str, Any]) -> None:
        """Upsert report and IOCs into Neo4j using batch operations.

        Args:
            report_data: Combined analysis results including report, IOCs, etc.
        """
        sha256 = report_data.get("sha256")
        filename = report_data.get("filename", "unknown")
        file_id = report_data.get("file_id", "")

        with self.driver.session() as session:
            # Create/merge file hash node
            session.execute_write(self._merge_hash_node, sha256, filename, file_id)

            # Process IOCs from strings (data is at top level from static_analysis result)
            strings = report_data.get("strings", {})
            iocs = strings.get("iocs", {})

            # Batch process IPv4 addresses
            ipv4_list = iocs.get("ipv4", [])
            if ipv4_list:
                session.execute_write(self._batch_merge_ips, sha256, ipv4_list)

            # Batch process Domains
            domains_list = iocs.get("domains", [])
            if domains_list:
                session.execute_write(self._batch_merge_domains, sha256, domains_list)

            # Batch process URLs
            urls_list = iocs.get("urls", [])
            if urls_list:
                session.execute_write(self._batch_merge_urls, sha256, urls_list)

            # Batch process Registry keys
            registry_list = iocs.get("registry_keys", [])
            if registry_list:
                session.execute_write(self._batch_merge_registry, sha256, registry_list)

            # Process YARA matches
            for match in report_data.get("yara", []):
                rule_name = match.get("rule_name", "")
                if rule_name:
                    session.execute_write(self._merge_yara_node, rule_name)
                    session.execute_write(self._connect_hash_to_yara, sha256, rule_name)

    def _merge_hash_node(self, tx, sha256: str, filename: str, file_id: str):
        """Create or merge hash node."""
        tx.run("""
            MERGE (h:Hash {value: $sha256})
            SET h.filename = $filename,
                h.file_id = $file_id,
                h.updated = datetime()
            RETURN h
        """, sha256=sha256, filename=filename, file_id=file_id)

    def _batch_merge_ips(self, tx, sha256: str, ips: list[str]):
        """Batch merge IP nodes and connections using UNWIND."""
        tx.run("""
            UNWIND $ips AS ip
            MERGE (i:IP {address: ip})
            SET i.updated = datetime()
            WITH i, ip
            MATCH (h:Hash {value: $sha256})
            MERGE (h)-[:CONNECTS_TO]->(i)
        """, sha256=sha256, ips=ips)

    def _batch_merge_domains(self, tx, sha256: str, domains: list[str]):
        """Batch merge domain nodes and connections using UNWIND."""
        tx.run("""
            UNWIND $domains AS domain
            MERGE (d:Domain {name: domain})
            SET d.updated = datetime()
            WITH d, domain
            MATCH (h:Hash {value: $sha256})
            MERGE (h)-[:DROPS]->(d)
        """, sha256=sha256, domains=domains)

    def _batch_merge_urls(self, tx, sha256: str, urls: list[str]):
        """Batch merge URL nodes and connections using UNWIND."""
        tx.run("""
            UNWIND $urls AS url
            MERGE (u:URL {value: url})
            SET u.updated = datetime()
            WITH u, url
            MATCH (h:Hash {value: $sha256})
            MERGE (h)-[:CONNECTS_TO]->(u)
        """, sha256=sha256, urls=urls)

    def _batch_merge_registry(self, tx, sha256: str, registry_keys: list[str]):
        """Batch merge registry key nodes and connections using UNWIND."""
        tx.run("""
            UNWIND $registry_keys AS reg
            MERGE (r:RegistryKey {key: reg})
            SET r.updated = datetime()
            WITH r, reg
            MATCH (h:Hash {value: $sha256})
            MERGE (h)-[:MODIFIES]->(r)
        """, sha256=sha256, registry_keys=registry_keys)

    def _merge_ip_node(self, tx, ip: str):
        """Create or merge IP node."""
        tx.run("""
            MERGE (i:IP {address: $ip})
            SET i.updated = datetime()
            RETURN i
        """, ip=ip)

    def _merge_domain_node(self, tx, domain: str):
        """Create or merge domain node."""
        tx.run("""
            MERGE (d:Domain {name: $domain})
            SET d.updated = datetime()
            RETURN d
        """, domain=domain)

    def _merge_url_node(self, tx, url: str):
        """Create or merge URL node."""
        tx.run("""
            MERGE (u:URL {value: $url})
            SET u.updated = datetime()
            RETURN u
        """, url=url)

    def _merge_registry_node(self, tx, reg: str):
        """Create or merge registry key node."""
        tx.run("""
            MERGE (r:RegistryKey {key: $reg})
            SET r.updated = datetime()
            RETURN r
        """, reg=reg)

    def _merge_yara_node(self, tx, rule_name: str):
        """Create or merge YARA rule/family node."""
        tx.run("""
            MERGE (y:YARARule {name: $rule_name})
            SET y.updated = datetime()
            RETURN y
        """, rule_name=rule_name)

    def _connect_hash_to_ip(self, tx, sha256: str, ip: str):
        """Connect hash to IP."""
        tx.run("""
            MATCH (h:Hash {value: $sha256}), (i:IP {address: $ip})
            MERGE (h)-[:CONNECTS_TO]->(i)
        """, sha256=sha256, ip=ip)

    def _connect_hash_to_domain(self, tx, sha256: str, domain: str):
        """Connect hash to domain."""
        tx.run("""
            MATCH (h:Hash {value: $sha256}), (d:Domain {name: $domain})
            MERGE (h)-[:DROPS]->(d)
        """, sha256=sha256, domain=domain)

    def _connect_hash_to_url(self, tx, sha256: str, url: str):
        """Connect hash to URL."""
        tx.run("""
            MATCH (h:Hash {value: $sha256}), (u:URL {value: $url})
            MERGE (h)-[:CONNECTS_TO]->(u)
        """, sha256=sha256, url=url)

    def _connect_hash_to_registry(self, tx, sha256: str, reg: str):
        """Connect hash to registry key."""
        tx.run("""
            MATCH (h:Hash {value: $sha256}), (r:RegistryKey {key: $reg})
            MERGE (h)-[:MODIFIES]->(r)
        """, sha256=sha256, reg=reg)

    def _connect_hash_to_yara(self, tx, sha256: str, rule_name: str):
        """Connect hash to YARA rule."""
        tx.run("""
            MATCH (h:Hash {value: $sha256}), (y:YARARule {name: $rule_name})
            MERGE (h)-[:MATCHES]->(y)
        """, sha256=sha256, rule_name=rule_name)

    def query(self, cypher: str, params: dict | None = None) -> list[dict]:
        """Execute a Cypher query and return results as list of dicts."""
        with self.driver.session() as session:
            result = session.run(cypher, params or {})
            return [_serialize_neo4j_value(dict(record)) for record in result]

    def get_all_nodes_edges(self, limit: int = 1000, file_id: str | None = None) -> dict[str, list]:
        """Get all nodes and edges for visualization, optionally filtered by file_id."""
        with self.driver.session() as session:
            if file_id:
                # Get subgraph for specific file
                nodes_result = session.run("""
                    MATCH (h:Hash {file_id: $file_id})-[r]-(m)
                    WITH collect(h) + collect(m) AS all_nodes
                    UNWIND all_nodes AS n
                    WITH DISTINCT n
                    RETURN n, labels(n) as labels, elementId(n) as element_id
                    LIMIT $limit
                """, file_id=file_id, limit=limit)
                
                edges_result = session.run("""
                    MATCH (h:Hash {file_id: $file_id})-[r]-(m)
                    RETURN h as a, m as b, type(r) as rel_type, elementId(h) as from_id, elementId(m) as to_id,
                           labels(h) as from_labels, labels(m) as to_labels
                    LIMIT $limit
                """, file_id=file_id, limit=limit)
            else:
                # Get nodes
                nodes_result = session.run("""
                    MATCH (n)
                    WHERE n.value IS NOT NULL OR n.address IS NOT NULL OR n.name IS NOT NULL OR n.key IS NOT NULL
                    RETURN n, labels(n) as labels, elementId(n) as element_id
                    LIMIT $limit
                """, limit=limit)

                # Get edges
                edges_result = session.run("""
                    MATCH (a)-[r]->(b)
                    RETURN a, b, type(r) as rel_type, elementId(a) as from_id, elementId(b) as to_id,
                           labels(a) as from_labels, labels(b) as to_labels
                    LIMIT $limit
                """, limit=limit)

            nodes = []
            for record in nodes_result:
                node = record["n"]
                labels = record["labels"]
                element_id = record["element_id"]
                label = labels[0] if labels else "Unknown"

                # Extract display value
                value = (node.get("value") or node.get("address") or
                        node.get("name") or node.get("key") or
                        node.get("filename") or str(element_id)[:16])

                nodes.append({
                    "id": f"{label}_{element_id}",
                    "label": label,
                    "value": value,
                    "properties": _serialize_neo4j_value(dict(node)),
                    "element_id": element_id,
                })

            edges = []
            for record in edges_result:
                from_label = record["from_labels"][0] if record["from_labels"] else "Unknown"
                to_label = record["to_labels"][0] if record["to_labels"] else "Unknown"
                edges.append({
                    "from": f"{from_label}_{record['from_id']}",
                    "to": f"{to_label}_{record['to_id']}",
                    "type": record["rel_type"],
                })

            return {"nodes": nodes, "edges": edges}


_updater: GraphUpdater | None = None


def get_updater() -> GraphUpdater:
    """Get or create global GraphUpdater instance."""
    global _updater
    if _updater is None:
        _updater = GraphUpdater()
    return _updater


def get_graph_data(limit: int = 1000, file_id: str | None = None) -> dict[str, list]:
    """Get graph data for visualization."""
    return get_updater().get_all_nodes_edges(limit, file_id)