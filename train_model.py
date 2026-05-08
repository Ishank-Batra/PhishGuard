import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

print("Loading dataset...")
df = pd.read_csv('dataset_phishing.csv')

# Separate features and label
X = df.drop(columns=['url', 'status'])
y = df['status'].map({'legitimate': 0, 'phishing': 1})

print(f"Dataset size: {X.shape}")
print(f"Phishing URLs: {y.sum()} | Legitimate URLs: {(y==0).sum()}")

# Split into training and testing
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

print("\nTraining model...")
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# Evaluate
print("\nEvaluating...")
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print(f"\nAccuracy: {accuracy * 100:.2f}%")
print("\nDetailed Report:")
print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))

# Save the model
joblib.dump(model, 'model/phishguard_model.pkl')
joblib.dump(list(X.columns), 'model/feature_names.pkl')
print("\nModel saved to model/phishguard_model.pkl")