# ai-infra-nuclei

Templates [nuclei](https://github.com/projectdiscovery/nuclei) pour les
**expositions d'infrastructure IA** — pas les CVE, les défauts de configuration.

## Pourquoi ce pack

Le dépôt officiel `nuclei-templates` est centré CVE. Or le risque dominant sur
l'infrastructure IA n'est pas une faille logicielle : c'est que **ces services
n'ont aucune authentification par défaut** et se retrouvent exposés en l'état.

Ollama, vLLM, ComfyUI, LangServe, Ray, MLflow, ChromaDB, Qdrant : aucun n'a
d'écran de connexion. Ils sont conçus pour tourner en local, sur un réseau de
confiance. Il suffit d'un `--host 0.0.0.0` pour que l'API de gestion complète
devienne publique — et c'est un réglage que tout le monde applique pour servir
une autre machine du réseau.

Couverture actuelle dans `nuclei-templates` au 2026-07-30 : LangServe 0 template,
ComfyUI 2, vLLM 3, Ollama 4. Face à des dizaines de milliers d'instances
exposées, c'est mince.

## Ce que couvre le pack

**Exposition** (`templates/exposure/`) — service atteignable sans
authentification, avec une preuve que l'API *répond*, pas seulement qu'un port
est ouvert.

**CVE** (`templates/cves/`) — vulnérabilités de l'écosystème IA sans template
amont.

<!-- couverture -->
185 templates, 182 produits.

| Produit | Template | Sévérité |
| --- | --- | --- |
| adk-python | [`google-adk-api-server-exposed`](templates/exposure/google-adk-api-server-exposed.yaml) | high |
| agent-zero | [`agent-zero-unauthenticated`](templates/exposure/agent-zero-unauthenticated.yaml) | high |
| agentos | [`agno-agentos-config-exposed`](templates/exposure/agno-agentos-config-exposed.yaml) | high |
| ai-toolkit | [`ai-toolkit-ui-exposed`](templates/exposure/ai-toolkit-ui-exposed.yaml) | high |
| aim | [`aim-tracking-server-exposed`](templates/exposure/aim-tracking-server-exposed.yaml) | medium |
| aio-sandbox | [`aio-sandbox-context-exposed`](templates/exposure/aio-sandbox-context-exposed.yaml) | critical |
| aistore | [`aistore-cluster-map-exposed`](templates/exposure/aistore-cluster-map-exposed.yaml) | high |
| anythingllm | [`anythingllm-exposed`](templates/exposure/anythingllm-exposed.yaml) | high |
| aphrodite-engine | [`aphrodite-engine-exposed`](templates/exposure/aphrodite-engine-exposed.yaml) | high |
| argilla-server | [`argilla-status-exposed`](templates/exposure/argilla-status-exposed.yaml) | low |
| autogen-studio | [`autogen-studio-no-auth`](templates/exposure/autogen-studio-no-auth.yaml) | high |
| automatic1111-stable-diffusion-webui | [`automatic1111-api-exposed`](templates/exposure/automatic1111-api-exposed.yaml) | high |
| bentoml | [`bentoml-yatai-exposed`](templates/exposure/bentoml-yatai-exposed.yaml) | high |
| bifrost | [`bifrost-gateway-exposed`](templates/exposure/bifrost-gateway-exposed.yaml) | high |
| bolt.diy | [`bolt-diy-configured-providers-exposed`](templates/exposure/bolt-diy-configured-providers-exposed.yaml) | high |
| chainlit | [`chainlit-project-settings-exposed`](templates/exposure/chainlit-project-settings-exposed.yaml) | medium |
| chat-ui | [`huggingface-chat-ui-models-exposed`](templates/exposure/huggingface-chat-ui-models-exposed.yaml) | high |
| chatterbox-tts-server | [`chatterbox-tts-server-exposed`](templates/exposure/chatterbox-tts-server-exposed.yaml) | medium |
| chroma | [`chromadb-open-instance`](templates/exposure/chromadb-open-instance.yaml) | high |
| clearml-server | [`clearml-server-exposed`](templates/exposure/clearml-server-exposed.yaml) | high |
| cog | [`cog-http-server-exposed`](templates/exposure/cog-http-server-exposed.yaml) | high |
| cognee | [`cognee-health-exposed`](templates/exposure/cognee-health-exposed.yaml) | medium |
| comfyui | [`comfyui-unauthenticated`](templates/exposure/comfyui-unauthenticated.yaml) | high |
| dagster-webserver | [`dagster-webserver-exposed`](templates/exposure/dagster-webserver-exposed.yaml) | high |
| db-gpt | [`db-gpt-webserver-exposed`](templates/exposure/db-gpt-webserver-exposed.yaml) | high |
| dcgm-exporter | [`dcgm-exporter-metrics-exposed`](templates/exposure/dcgm-exporter-metrics-exposed.yaml) | medium |
| determined | [`determined-master-info-exposed`](templates/exposure/determined-master-info-exposed.yaml) | medium |
| device-metrics-exporter | [`amd-device-metrics-exporter-exposed`](templates/exposure/amd-device-metrics-exporter-exposed.yaml) | medium |
| dify | [`dify-exposed-console`](templates/exposure/dify-exposed-console.yaml) | high |
| docling-serve | [`docling-serve-version-exposed`](templates/exposure/docling-serve-version-exposed.yaml) | medium |
| docsgpt | [`docsgpt-config-auth-disabled`](templates/exposure/docsgpt-config-auth-disabled.yaml) | high |
| dynamo | [`dynamo-frontend-exposed`](templates/exposure/dynamo-frontend-exposed.yaml) | high |
| easy-dataset | [`easy-dataset-model-config-exposed`](templates/exposure/easy-dataset-model-config-exposed.yaml) | high |
| easydiffusion | [`easydiffusion-system-info-exposed`](templates/exposure/easydiffusion-system-info-exposed.yaml) | high |
| eliza | [`elizaos-agents-exposed`](templates/exposure/elizaos-agents-exposed.yaml) | high |
| evidently | [`evidently-ui-exposed`](templates/exposure/evidently-ui-exposed.yaml) | medium |
| exo | [`exo-cluster-state-exposed`](templates/exposure/exo-cluster-state-exposed.yaml) | high |
| fastchat | [`fastchat-controller-exposed`](templates/exposure/fastchat-controller-exposed.yaml) | high |
| fastdeploy | [`fastdeploy-api-server-exposed`](templates/exposure/fastdeploy-api-server-exposed.yaml) | high |
| fastgpt | [`fastgpt-init-data-exposed`](templates/exposure/fastgpt-init-data-exposed.yaml) | medium |
| feast | [`feast-vector-stores-exposed`](templates/exposure/feast-vector-stores-exposed.yaml) | high |
| fiftyone | [`fiftyone-app-server-exposed`](templates/exposure/fiftyone-app-server-exposed.yaml) | high |
| firecrawl | [`firecrawl-self-hosted-unauthenticated`](templates/exposure/firecrawl-self-hosted-unauthenticated.yaml) | high |
| fish-speech | [`fish-speech-api-exposed`](templates/exposure/fish-speech-api-exposed.yaml) | high |
| flowise | [`flowise-unauthenticated-api`](templates/exposure/flowise-unauthenticated-api.yaml) | critical |
| flyteadmin | [`flyteadmin-api-exposed`](templates/exposure/flyteadmin-api-exposed.yaml) | high |
| gaudi-metric-exporter | [`gaudi-metric-exporter-exposed`](templates/exposure/gaudi-metric-exporter-exposed.yaml) | medium |
| gpt-researcher | [`gpt-researcher-server-exposed`](templates/exposure/gpt-researcher-server-exposed.yaml) | high |
| gpt-sovits | [`gpt-sovits-api-exposed`](templates/exposure/gpt-sovits-api-exposed.yaml) | high |
| gpud | [`gpud-machine-info-exposed`](templates/exposure/gpud-machine-info-exposed.yaml) | medium |
| gpustack | [`gpustack-metrics-exposed`](templates/exposure/gpustack-metrics-exposed.yaml) | medium |
| gradio | [`gradio-app-exposed`](templates/exposure/gradio-app-exposed.yaml) | medium |
| graphiti | [`graphiti-server-exposed`](templates/exposure/graphiti-server-exposed.yaml) | high |
| gravitino | [`gravitino-metalakes-exposed`](templates/exposure/gravitino-metalakes-exposed.yaml) | high |
| grobid | [`grobid-service-health-exposed`](templates/exposure/grobid-service-health-exposed.yaml) | medium |
| guardrails-api | [`guardrails-ai-server-exposed`](templates/exposure/guardrails-ai-server-exposed.yaml) | high |
| h2o-3 | [`h2o-cluster-status-exposed`](templates/exposure/h2o-cluster-status-exposed.yaml) | high |
| hami | [`hami-metrics-exposed`](templates/exposure/hami-metrics-exposed.yaml) | medium |
| hayhooks | [`hayhooks-status-exposed`](templates/exposure/hayhooks-status-exposed.yaml) | high |
| holmesgpt | [`holmesgpt-api-info-exposed`](templates/exposure/holmesgpt-api-info-exposed.yaml) | high |
| immich-machine-learning | [`immich-machine-learning-exposed`](templates/exposure/immich-machine-learning-exposed.yaml) | medium |
| infinity | [`infinity-embedding-server-exposed`](templates/exposure/infinity-embedding-server-exposed.yaml) | medium |
| infinity-db | [`infinity-db-databases-exposed`](templates/exposure/infinity-db-databases-exposed.yaml) | high |
| inspect-ai | [`inspect-ai-view-exposed`](templates/exposure/inspect-ai-view-exposed.yaml) | medium |
| invokeai | [`invokeai-runtime-config-exposed`](templates/exposure/invokeai-runtime-config-exposed.yaml) | high |
| jupyter_server | [`jupyter-no-token`](templates/exposure/jupyter-no-token.yaml) | critical |
| kaito-ragengine | [`kaito-ragengine-documents-exposed`](templates/exposure/kaito-ragengine-documents-exposed.yaml) | high |
| kedro-viz | [`kedro-viz-exposed`](templates/exposure/kedro-viz-exposed.yaml) | medium |
| kernel-images | [`kernel-images-api-exposed`](templates/exposure/kernel-images-api-exposed.yaml) | critical |
| khoj | [`khoj-user-info-exposed`](templates/exposure/khoj-user-info-exposed.yaml) | high |
| koboldcpp | [`koboldcpp-server-exposed`](templates/exposure/koboldcpp-server-exposed.yaml) | high |
| kokoro-fastapi | [`kokoro-fastapi-exposed`](templates/exposure/kokoro-fastapi-exposed.yaml) | medium |
| kserve | [`kserve-model-server-exposed`](templates/exposure/kserve-model-server-exposed.yaml) | high |
| kubeai | [`kubeai-models-exposed`](templates/exposure/kubeai-models-exposed.yaml) | high |
| kubeflow-pipelines | [`kubeflow-pipelines-exposed`](templates/exposure/kubeflow-pipelines-exposed.yaml) | high |
| label-studio | [`label-studio-signup-open`](templates/exposure/label-studio-signup-open.yaml) | medium |
| label-studio-ml-backend | [`label-studio-ml-backend-exposed`](templates/exposure/label-studio-ml-backend-exposed.yaml) | medium |
| langflow | [`CVE-2026-0770`](templates/cves/CVE-2026-0770.yaml) | critical |
| langflow | [`CVE-2026-55255`](templates/cves/CVE-2026-55255.yaml) | high |
| langflow | [`langflow-unauthenticated`](templates/exposure/langflow-unauthenticated.yaml) | critical |
| langfuse | [`langfuse-health-exposed`](templates/exposure/langfuse-health-exposed.yaml) | medium |
| langgraph-api | [`langgraph-server-unauthenticated`](templates/exposure/langgraph-server-unauthenticated.yaml) | high |
| langserve | [`langserve-exposed-playground`](templates/exposure/langserve-exposed-playground.yaml) | high |
| lemonade | [`lemonade-server-exposed`](templates/exposure/lemonade-server-exposed.yaml) | high |
| letta | [`letta-server-unauthenticated`](templates/exposure/letta-server-unauthenticated.yaml) | high |
| librechat | [`librechat-open-registration`](templates/exposure/librechat-open-registration.yaml) | medium |
| lightllm | [`lightllm-server-exposed`](templates/exposure/lightllm-server-exposed.yaml) | high |
| lightpanda | [`lightpanda-cdp-exposed`](templates/exposure/lightpanda-cdp-exposed.yaml) | high |
| lightrag | [`lightrag-server-exposed`](templates/exposure/lightrag-server-exposed.yaml) | high |
| litellm | [`litellm-proxy-no-master-key`](templates/exposure/litellm-proxy-no-master-key.yaml) | high |
| litserve | [`litserve-info-exposed`](templates/exposure/litserve-info-exposed.yaml) | medium |
| llama-cpp-python | [`llama-cpp-python-server-exposed`](templates/exposure/llama-cpp-python-server-exposed.yaml) | high |
| llama-deploy | [`llama-deploy-apiserver-exposed`](templates/exposure/llama-deploy-apiserver-exposed.yaml) | high |
| llama-factory | [`llama-factory-api-exposed`](templates/exposure/llama-factory-api-exposed.yaml) | high |
| llama-stack | [`ogx-providers-exposed`](templates/exposure/ogx-providers-exposed.yaml) | high |
| llama-swap | [`llama-swap-exposed`](templates/exposure/llama-swap-exposed.yaml) | high |
| llama.cpp | [`llamacpp-server-exposed`](templates/exposure/llamacpp-server-exposed.yaml) | high |
| lm-studio | [`lmstudio-server-exposed`](templates/exposure/lmstudio-server-exposed.yaml) | medium |
| lmdeploy | [`lmdeploy-unauthenticated-api`](templates/exposure/lmdeploy-unauthenticated-api.yaml) | high |
| localagi | [`localagi-agents-exposed`](templates/exposure/localagi-agents-exposed.yaml) | high |
| localai | [`localai-unauthenticated-api`](templates/exposure/localai-unauthenticated-api.yaml) | high |
| marker | [`marker-server-exposed`](templates/exposure/marker-server-exposed.yaml) | medium |
| marqo | [`marqo-unauthenticated`](templates/exposure/marqo-unauthenticated.yaml) | high |
| mastra | [`mastra-agents-exposed`](templates/exposure/mastra-agents-exposed.yaml) | high |
| mcpo | [`mcpo-proxy-exposed`](templates/exposure/mcpo-proxy-exposed.yaml) | high |
| memos | [`memos-server-exposed`](templates/exposure/memos-server-exposed.yaml) | high |
| metaflow-service | [`metaflow-metadata-service-exposed`](templates/exposure/metaflow-metadata-service-exposed.yaml) | high |
| milvus | [`milvus-exposed`](templates/exposure/milvus-exposed.yaml) | high |
| mineru | [`mineru-api-exposed`](templates/exposure/mineru-api-exposed.yaml) | medium |
| mistralrs | [`mistralrs-server-exposed`](templates/exposure/mistralrs-server-exposed.yaml) | high |
| mlc-llm | [`mlc-llm-serve-exposed`](templates/exposure/mlc-llm-serve-exposed.yaml) | high |
| mlflow | [`mlflow-tracking-server-unauth`](templates/exposure/mlflow-tracking-server-unauth.yaml) | critical |
| mlrun | [`mlrun-client-spec-exposed`](templates/exposure/mlrun-client-spec-exposed.yaml) | high |
| mlserver | [`mlserver-metadata-exposed`](templates/exposure/mlserver-metadata-exposed.yaml) | high |
| model-registry | [`kubeflow-model-registry-exposed`](templates/exposure/kubeflow-model-registry-exposed.yaml) | high |
| model-runner | [`docker-model-runner-exposed`](templates/exposure/docker-model-runner-exposed.yaml) | high |
| morphik-core | [`morphik-bypass-auth-exposed`](templates/exposure/morphik-bypass-auth-exposed.yaml) | high |
| ms-swift | [`ms-swift-deploy-exposed`](templates/exposure/ms-swift-deploy-exposed.yaml) | high |
| nemo-guardrails | [`nemo-guardrails-server-exposed`](templates/exposure/nemo-guardrails-server-exposed.yaml) | high |
| new-api | [`new-api-setup-uninitialized`](templates/exposure/new-api-setup-uninitialized.yaml) | high |
| nextchat | [`nextchat-open-instance`](templates/exposure/nextchat-open-instance.yaml) | high |
| nim | [`nvidia-nim-metadata-exposed`](templates/exposure/nvidia-nim-metadata-exposed.yaml) | high |
| nvidia_gpu_exporter | [`nvidia-gpu-exporter-metrics-exposed`](templates/exposure/nvidia-gpu-exporter-metrics-exposed.yaml) | medium |
| ollama | [`ollama-model-pull-abuse`](templates/exposure/ollama-model-pull-abuse.yaml) | high |
| ollama | [`ollama-unauthenticated-api`](templates/exposure/ollama-unauthenticated-api.yaml) | high |
| onyx | [`onyx-versions-exposed`](templates/exposure/onyx-versions-exposed.yaml) | low |
| opea | [`opea-microservice-health-check-exposed`](templates/exposure/opea-microservice-health-check-exposed.yaml) | high |
| open-notebook | [`open-notebook-auth-disabled`](templates/exposure/open-notebook-auth-disabled.yaml) | high |
| open-webui | [`open-webui-signup-enabled`](templates/exposure/open-webui-signup-enabled.yaml) | medium |
| opencode | [`opencode-server-exposed`](templates/exposure/opencode-server-exposed.yaml) | critical |
| openhands-agent-server | [`openhands-agent-server-exposed`](templates/exposure/openhands-agent-server-exposed.yaml) | critical |
| openvino-model-server | [`openvino-model-server-exposed`](templates/exposure/openvino-model-server-exposed.yaml) | high |
| opik | [`opik-projects-exposed`](templates/exposure/opik-projects-exposed.yaml) | high |
| optuna-dashboard | [`optuna-dashboard-exposed`](templates/exposure/optuna-dashboard-exposed.yaml) | high |
| paddlex | [`paddlex-serving-health-exposed`](templates/exposure/paddlex-serving-health-exposed.yaml) | medium |
| parlant | [`parlant-server-exposed`](templates/exposure/parlant-server-exposed.yaml) | high |
| phoenix | [`arize-phoenix-exposed`](templates/exposure/arize-phoenix-exposed.yaml) | high |
| piper | [`piper-tts-http-server-exposed`](templates/exposure/piper-tts-http-server-exposed.yaml) | medium |
| portkey-gateway | [`portkey-gateway-exposed`](templates/exposure/portkey-gateway-exposed.yaml) | medium |
| prefect | [`prefect-server-admin-exposed`](templates/exposure/prefect-server-admin-exposed.yaml) | high |
| presidio | [`presidio-analyzer-exposed`](templates/exposure/presidio-analyzer-exposed.yaml) | medium |
| privategpt | [`privategpt-artifacts-exposed`](templates/exposure/privategpt-artifacts-exposed.yaml) | high |
| production-stack | [`vllm-production-stack-router-exposed`](templates/exposure/vllm-production-stack-router-exposed.yaml) | high |
| promptfoo | [`promptfoo-server-exposed`](templates/exposure/promptfoo-server-exposed.yaml) | high |
| qdrant | [`qdrant-no-api-key`](templates/exposure/qdrant-no-api-key.yaml) | high |
| ragflow | [`ragflow-config-exposed`](templates/exposure/ragflow-config-exposed.yaml) | medium |
| rasa | [`rasa-server-status-exposed`](templates/exposure/rasa-server-status-exposed.yaml) | high |
| ray | [`ray-dashboard-job-submission`](templates/exposure/ray-dashboard-job-submission.yaml) | critical |
| roboflow-inference | [`roboflow-inference-server-exposed`](templates/exposure/roboflow-inference-server-exposed.yaml) | high |
| sdnext | [`sdnext-api-version-exposed`](templates/exposure/sdnext-api-version-exposed.yaml) | high |
| sgl-model-gateway | [`sglang-model-gateway-workers-exposed`](templates/exposure/sglang-model-gateway-workers-exposed.yaml) | high |
| sglang | [`sglang-server-exposed`](templates/exposure/sglang-server-exposed.yaml) | high |
| sillytavern | [`sillytavern-exposed`](templates/exposure/sillytavern-exposed.yaml) | high |
| skypilot | [`skypilot-api-server-exposed`](templates/exposure/skypilot-api-server-exposed.yaml) | high |
| speaches | [`speaches-server-exposed`](templates/exposure/speaches-server-exposed.yaml) | medium |
| stable-diffusion.cpp | [`stable-diffusion-cpp-server-exposed`](templates/exposure/stable-diffusion-cpp-server-exposed.yaml) | high |
| steel-browser | [`steel-browser-sessions-exposed`](templates/exposure/steel-browser-sessions-exposed.yaml) | high |
| streamlit | [`streamlit-app-exposed`](templates/exposure/streamlit-app-exposed.yaml) | medium |
| swarmui | [`swarmui-new-session-exposed`](templates/exposure/swarmui-new-session-exposed.yaml) | high |
| tabby | [`tabby-health-exposed`](templates/exposure/tabby-health-exposed.yaml) | medium |
| ten-framework | [`ten-agent-server-graphs-exposed`](templates/exposure/ten-agent-server-graphs-exposed.yaml) | high |
| tensorboard | [`tensorboard-exposed`](templates/exposure/tensorboard-exposed.yaml) | medium |
| tensorflow-serving | [`tensorflow-serving-model-status-exposed`](templates/exposure/tensorflow-serving-model-status-exposed.yaml) | high |
| tensorrt_llm | [`tensorrt-llm-serve-exposed`](templates/exposure/tensorrt-llm-serve-exposed.yaml) | high |
| text-embeddings-inference | [`text-embeddings-inference-exposed`](templates/exposure/text-embeddings-inference-exposed.yaml) | medium |
| text-generation-inference | [`text-generation-inference-exposed`](templates/exposure/text-generation-inference-exposed.yaml) | high |
| text-generation-webui | [`text-generation-webui-internal-api-exposed`](templates/exposure/text-generation-webui-internal-api-exposed.yaml) | high |
| torchserve | [`torchserve-management-api-open`](templates/exposure/torchserve-management-api-open.yaml) | critical |
| triton-inference-server | [`triton-inference-server-exposed`](templates/exposure/triton-inference-server-exposed.yaml) | high |
| truss | [`truss-inference-server-exposed`](templates/exposure/truss-inference-server-exposed.yaml) | high |
| txtai | [`txtai-api-exposed`](templates/exposure/txtai-api-exposed.yaml) | high |
| unity_catalog | [`unity-catalog-catalogs-exposed`](templates/exposure/unity-catalog-catalogs-exposed.yaml) | high |
| unstructured-api | [`unstructured-api-exposed`](templates/exposure/unstructured-api-exposed.yaml) | medium |
| vane | [`vane-config-exposed`](templates/exposure/vane-config-exposed.yaml) | high |
| vanna | [`vanna-flask-no-auth`](templates/exposure/vanna-flask-no-auth.yaml) | high |
| verba | [`verba-health-exposed`](templates/exposure/verba-health-exposed.yaml) | medium |
| vespa | [`vespa-config-server-exposed`](templates/exposure/vespa-config-server-exposed.yaml) | critical |
| vibe-kanban | [`vibe-kanban-info-exposed`](templates/exposure/vibe-kanban-info-exposed.yaml) | critical |
| vllm | [`vllm-unauthenticated-api`](templates/exposure/vllm-unauthenticated-api.yaml) | high |
| voltagent | [`voltagent-agents-exposed`](templates/exposure/voltagent-agents-exposed.yaml) | high |
| weaviate | [`weaviate-anonymous-access`](templates/exposure/weaviate-anonymous-access.yaml) | high |
| whisper-asr-webservice | [`whisper-asr-webservice-exposed`](templates/exposure/whisper-asr-webservice-exposed.yaml) | medium |
| whisper.cpp | [`whispercpp-server-exposed`](templates/exposure/whispercpp-server-exposed.yaml) | medium |
| xinference | [`xinference-exposed`](templates/exposure/xinference-exposed.yaml) | high |
| zenml | [`zenml-server-info-exposed`](templates/exposure/zenml-server-info-exposed.yaml) | medium |
<!-- /couverture -->

Tableau écrit par `python3 scripts/coverage.py --readme` ; la suite de tests
refuse qu'il diverge du contenu de `templates/`.

## Usage

```bash
nuclei -t templates/ -u https://cible
nuclei -t templates/exposure/ -l cibles.txt -tags ai
```

## Règle de qualité

Un matcher doit **prouver l'exposition**, pas deviner. Un template qui ne teste
que le code HTTP 200 déclenche sur n'importe quel serveur vivant et n'a aucune
valeur — c'est le motif de rejet le plus fréquent en amont, et la suite de tests
le refuse (`test_matcher_is_not_status_only`).

Chaque template doit passer :

```bash
python3 -m pytest -q      # structure, sévérité, références, matchers
nuclei -validate -t templates/
```

## Contribuer

Les templates jugés bons sont ensuite proposés à
[`projectdiscovery/nuclei-templates`](https://github.com/projectdiscovery/nuclei-templates)
— ce pack sert d'antichambre, pas de silo.

## Portée

Détection en lecture seule. Aucun template n'exécute de charge utile, ne modifie
d'état, ni ne consomme de ressource au-delà d'une requête. À n'utiliser que sur
une infrastructure que vous possédez ou pour laquelle vous avez une autorisation
écrite.

## Qui maintient ce pack

Adel Bouachraoui, fondateur de [Hydra Security](https://hydrasecurity.fr/) (tests d'intrusion).
Pour situer un scan par rapport à un test d'intrusion :
[scan de vulnérabilités ou test d'intrusion](https://hydrasecurity.fr/guides/scan-vulnerabilites-ou-test-intrusion).

## Licence

MIT
