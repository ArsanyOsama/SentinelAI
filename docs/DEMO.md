# SentinelAI walkthrough

## University and analyst demonstration

1. Start with **Overview**. Explain the analyst's decision, the model's availability, and the 250,000-flow same-source test. Adjust the workload assumptions to show why false alerts still matter when attack prevalence is low.
2. Open **Guided demo** and choose **One-way UDP flow**. The synthetic flow passes the 32-field contract. Its reference score is `0.748528`, above the fixed `0.645621` threshold. Open the feature and contribution details to trace validation, the 66 engineered features, the 400 fitted model inputs and the final decision.
3. In the private local demo, compare the **Correct alert**, **Correct pass**, **False alert** and **Missed attack**. Explain the difference between the model decision and the dataset label. Download an evidence report after selecting an illustrative disposition.
4. In **Batch analysis**, use the synthetic example and score it. In **Review queue**, turn off **Flagged flows only**, open the example, record a disposition and export. Match the flow ID across the prediction and the exported report.
5. Open **Model assurance**. Show the error counts and reliability diagram, then use the master notebook for fold comparisons and parameters. Explain that reliability, discrimination and operating workload answer different questions.

## Two-minute portfolio cut

- Open on the analyst question and click **Open guided investigation**.
- Use the synthetic UDP flow only. Pause on the score, threshold and strongest signed signal, then show the exported evidence IDs.
- End on Model assurance. Cite the same-source holdout, 0.9884 average precision and 234 missed attacks. Mention live local inference and the public preview's recorded examples. Use the Overview and synthetic guided screens for portfolio screenshots and keep the private benchmark cases off camera.

Contributor names and public sharing of the fitted model require team verification. The existing author and dataset attribution remains in the project history and dataset card.
