# ===============================
# Install dependencies
# ===============================
!pip install -q datasets pandas

import re
import pandas as pd
from datasets import load_dataset

# ===============================
# Load dataset
# ===============================
dataset = load_dataset("LorenzH/juliet_test_suite_c_1_3")

print(dataset)
print(dataset["train"].features)

# ===============================
# CWE mapping (your targets)
# ===============================
CWE_MAP = {
    "CWE121": "buffer_overflow_stack",
    "CWE122": "buffer_overflow_heap",
    "CWE680": "buffer_overflow_integer",
    "CWE78":  "command_injection",
    "CWE259": "hardcoded_password",
    "CWE321": "hardcoded_crypto_key",
    "CWE22":  "path_traversal_relative",
    "CWE23":  "path_traversal_relative2",
    "CWE36":  "path_traversal_absolute",
}

TARGET_CWES = set(CWE_MAP.keys())

# ===============================
# CWE extractor (CORRECT)
# ===============================
def extract_cwe(class_field):
    m = re.search(r"CWE\d+", class_field)
    return m.group(0) if m else None

# ===============================
# Build dataset
# ===============================
def extract_cwe(class_id):
    return f"CWE{int(class_id)}"
rows = []

for split in ["train", "test"]:
    print(f"Processing {split}...")

    for i in range(len(dataset[split])):
        ex = dataset[split][i]

        cwe = extract_cwe(ex["class"])

        if cwe not in TARGET_CWES:
            continue

        # Vulnerable
        rows.append({
            "split": split,
            "filename": ex["filename"],
            "cwe": cwe,
            "vuln_type": CWE_MAP[cwe],
            "label": 1,
            "code": ex["bad"]
        })

        # Secure
        rows.append({
            "split": split,
            "filename": ex["filename"],
            "cwe": cwe,
            "vuln_type": CWE_MAP[cwe],
            "label": 0,
            "code": ex["good"]
        })

final_df = pd.DataFrame(rows)

print("\nTotal samples:", len(final_df))
print("\nCWE distribution:\n", final_df["cwe"].value_counts())
print("\nLabel distribution:\n", final_df["label"].value_counts())


import torch
import networkx as nx
from pycparser import c_parser, c_ast
from torch_geometric.data import Data

!pip install -q pycparser torch torch-geometric networkx
import re

def extract_functions(code):
    """
    Extract C function definitions safely.
    """
    funcs = re.findall(
        r"(?:void|int|char|float|double)\s+\w+\s*\([^)]*\)\s*\{[\s\S]*?\}",
        code
    )
    return funcs
import networkx as nx
from pycparser import c_parser, c_ast

parser = c_parser.CParser()

class ASTGraphBuilder(c_ast.NodeVisitor):
    def __init__(self):
        self.graph = nx.DiGraph()
        self.node_types = {}
        self.current_id = 0

    def _new_node(self, node):
        nid = self.current_id
        self.current_id += 1
        self.graph.add_node(nid)
        self.node_types[nid] = type(node).__name__
        return nid

    def visit(self, node, parent=None):
        nid = self._new_node(node)
        if parent is not None:
            self.graph.add_edge(parent, nid)

        for _, child in node.children():
            self.visit(child, nid)
import torch
from torch_geometric.data import Data

def function_to_graph(func_code, label):
    try:
        ast = parser.parse(func_code)
    except:
        return None

    builder = ASTGraphBuilder()
    builder.visit(ast)

    if len(builder.graph.nodes) == 0:
        return None

    # Node feature encoding
    types = list(set(builder.node_types.values()))
    type_map = {t: i for i, t in enumerate(types)}

    x = torch.zeros((len(builder.node_types), len(types)))
    for nid, t in builder.node_types.items():
        x[nid][type_map[t]] = 1

    edge_index = torch.tensor(list(builder.graph.edges)).t().contiguous()

    return Data(x=x, edge_index=edge_index, y=torch.tensor([label]))
graph = None

for idx, row in final_df.iterrows():
    funcs = extract_functions(row["code"])

    for f in funcs:
        graph = function_to_graph(f, row["label"])
        if graph is not None:
            print("Parsed function from row:", idx)
            break

    if graph is not None:
        break

print(graph)
print("Nodes:", graph.num_nodes)
print("Edges:", graph.num_edges)
print("Label:", graph.y.item())


# Step 0: get all unique node types in dataset
global_node_types = set()

for _, row in final_df.iterrows():
    funcs = extract_functions(row["code"])
    for f in funcs:
        try:
            ast = parser.parse(f)
            builder = ASTGraphBuilder()
            builder.visit(ast)
            global_node_types.update(builder.node_types.values())
        except:
            continue

global_node_types = list(global_node_types)
type_to_idx = {t:i for i,t in enumerate(global_node_types)}
print("Total global node types:", len(global_node_types))
def function_to_graph(f_code, label, type_to_idx):
    try:
        ast = parser.parse(f_code)
    except:
        return None

    builder = ASTGraphBuilder()
    builder.visit(ast)

    if len(builder.graph.nodes) == 0:
        return None

    # Fixed-length one-hot using global types
    x = torch.zeros((len(builder.node_types), len(type_to_idx)))
    for nid, t in builder.node_types.items():
        if t in type_to_idx:
            x[nid][type_to_idx[t]] = 1

    edge_index = torch.tensor(list(builder.graph.edges), dtype=torch.long).t().contiguous()
    return Data(x=x, edge_index=edge_index, y=torch.tensor([label]))


from torch_geometric.data import Dataset

class JulietASTDataset(Dataset):
    def __init__(self, df, type_to_idx):
        super().__init__()
        self.graphs = []
        for _, row in df.iterrows():
            funcs = extract_functions(row["code"])
            for f in funcs:
                g = function_to_graph(f, row["label"], type_to_idx)
                if g is not None:
                    self.graphs.append(g)
        print(f"Total AST graphs created: {len(self.graphs)}")

    def len(self):
        return len(self.graphs)

    def get(self, idx):
        return self.graphs[idx]


dataset = JulietASTDataset(final_df, type_to_idx)
from torch_geometric.loader import DataLoader

train_loader = DataLoader(dataset, batch_size=16, shuffle=True)

batch = next(iter(train_loader))

print(batch)
print("Total nodes in batch:", batch.num_nodes)
print("Total graphs in batch:", batch.num_graphs)
print("Labels:", batch.y)


import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GINConv, global_add_pool
from torch_geometric.loader import DataLoader
class GINClassifier(nn.Module):
    def __init__(self, num_node_features, hidden_dim=64, num_classes=2):
        super().__init__()

        # 3-layer GIN
        self.conv1 = GINConv(nn.Sequential(nn.Linear(num_node_features, hidden_dim),
                                           nn.ReLU(),
                                           nn.Linear(hidden_dim, hidden_dim)))
        self.conv2 = GINConv(nn.Sequential(nn.Linear(hidden_dim, hidden_dim),
                                           nn.ReLU(),
                                           nn.Linear(hidden_dim, hidden_dim)))
        self.conv3 = GINConv(nn.Sequential(nn.Linear(hidden_dim, hidden_dim),
                                           nn.ReLU(),
                                           nn.Linear(hidden_dim, hidden_dim)))

        # Graph pooling
        self.pool = global_add_pool

        # Classifier
        self.fc = nn.Linear(hidden_dim, num_classes)

    def forward(self, x, edge_index, batch):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.conv2(x, edge_index)
        x = F.relu(x)
        x = self.conv3(x, edge_index)
        x = F.relu(x)

        x = self.pool(x, batch)
        x = self.fc(x)
        return x
from sklearn.model_selection import train_test_split

# Split graphs
train_graphs, test_graphs = train_test_split(dataset.graphs, test_size=0.2, random_state=42)

train_loader = DataLoader(train_graphs, batch_size=16, shuffle=True)
test_loader = DataLoader(test_graphs, batch_size=16, shuffle=False)
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

model = GINClassifier(num_node_features=14).to(device)
optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
criterion = nn.CrossEntropyLoss()

epochs = 20

for epoch in range(1, epochs+1):
    model.train()
    total_loss = 0
    for batch in train_loader:
        batch = batch.to(device)
        optimizer.zero_grad()
        out = model(batch.x.float(), batch.edge_index, batch.batch)
        loss = criterion(out, batch.y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item() * batch.num_graphs

    total_loss /= len(train_loader.dataset)
    print(f"Epoch {epoch}, Loss: {total_loss:.4f}")
#--------------------------------
#	MODEL EVALUATION
#--------------------------------

model.eval()
correct = 0
total = 0

with torch.no_grad():
    for batch in test_loader:
        batch = batch.to(device)
        out = model(batch.x.float(), batch.edge_index, batch.batch)
        pred = out.argmax(dim=1)
        correct += (pred == batch.y).sum().item()
        total += batch.num_graphs

print("Test Accuracy:", correct / total)