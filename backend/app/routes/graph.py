"""Neo4j graph endpoints with real integration."""
from flask import Blueprint, jsonify, request

from app.pipeline.graph_updater import get_graph_data, get_updater

bp = Blueprint("graph", __name__, url_prefix="/api/graph")


@bp.route("/iocs", methods=["GET"])
def get_all_iocs():
    """Get all IOCs from Neo4j as nodes and edges."""
    limit = int(request.args.get("limit", 1000))
    file_id = request.args.get("file_id")
    try:
        data = get_graph_data(limit, file_id)
        return jsonify({
            "nodes": data["nodes"],
            "edges": data["edges"],
            "counts": {
                "nodes": len(data["nodes"]),
                "edges": len(data["edges"]),
            },
        }), 200
    except Exception as e:
        return jsonify({
            "nodes": [],
            "edges": [],
            "error": str(e),
        }), 500


@bp.route("/query", methods=["POST"])
def custom_query():
    """Execute custom Cypher query."""
    data = request.get_json() or {}
    cypher = data.get("query", "")
    params = data.get("params", {})

    if not cypher:
        return jsonify({"error": "Query required"}), 400

    try:
        updater = get_updater()
        results = updater.query(cypher, params)
        return jsonify({"results": results}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@bp.route("/neighbors/<node_id>", methods=["GET"])
def get_neighbors(node_id: str):
    """Get neighbors of a specific node."""
    try:
        updater = get_updater()
        # Parse node_id format: Label_elementid
        if "_" not in node_id:
            return jsonify({"error": "Invalid node_id format"}), 400

        label, element_id = node_id.split("_", 1)
        query = f"""
            MATCH (n:{label})-[r]-(m)
            WHERE n.element_id = $element_id
            RETURN n, r, m, labels(n) as nl, labels(m) as ml, type(r) as rel_type
            LIMIT 100
        """
        results = updater.query(query, {"element_id": element_id})

        nodes = {}
        edges = []
        for record in results:
            for n in [record["n"], record["m"]]:
                n_id = f"{record['nl'][0] if record['nl'] else 'Unknown'}_{n.element_id}"
                if n_id not in nodes:
                    nodes[n_id] = {
                        "id": n_id,
                        "label": record["nl"][0] if record["nl"] else "Unknown",
                        "value": n.get("value") or n.get("address") or n.get("name") or str(n.get("value", "")),
                        "properties": dict(n),
                    }
            edges.append({
                "from": f"{record['nl'][0] if record['nl'] else 'Unknown'}_{record['n'].element_id}",
                "to": f"{record['ml'][0] if record['ml'] else 'Unknown'}_{record['m'].element_id}",
                "type": record["rel_type"],
            })

        return jsonify({
            "nodes": list(nodes.values()),
            "edges": edges,
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500