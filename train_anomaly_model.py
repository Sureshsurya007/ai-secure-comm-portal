"""CLI script to train and evaluate the Isolation Forest anomaly detection model."""

from src.anomaly_detector import train_and_evaluate_model


def main() -> None:
    metrics = train_and_evaluate_model()
    print("Isolation Forest Anomaly Detector — Held-Out Evaluation:")
    print(f"  Accuracy : {metrics['accuracy']:.2f}%")
    print(f"  Precision: {metrics['precision']:.2f}%")
    print(f"  Recall   : {metrics['recall']:.2f}%")
    print(f"  F1-Score : {metrics['f1_score']:.2f}%")
    print(f"  Samples  : {metrics['test_samples']}")


if __name__ == "__main__":
    main()
