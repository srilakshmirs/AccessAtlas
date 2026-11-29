import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  DEFAULT_DATASET,
  fetchDatasets,
  getActiveDataset,
  setActiveDataset,
} from '../api';

const DatasetContext = createContext({
  datasetId: DEFAULT_DATASET,
  datasets: [],
  datasetsLoading: false,
  datasetsError: null,
  setDatasetId: () => {},
});

export function DatasetProvider({ children }) {
  // Initial value comes from localStorage (read by api.js), so the first requests already
  // use the dataset the user picked last time.
  const [datasetId, setDatasetIdState] = useState(() => getActiveDataset());
  const [datasets, setDatasets] = useState([]);
  const [datasetsLoading, setDatasetsLoading] = useState(true);
  const [datasetsError, setDatasetsError] = useState(null);

  // Update api.js first so any request fired by the re-render that follows is scoped correctly.
  const setDatasetId = useCallback((id) => {
    setActiveDataset(id);
    setDatasetIdState(id || DEFAULT_DATASET);
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchDatasets()
      .then((list) => {
        if (cancelled) return;
        setDatasets(list);
        // A saved selection that no longer exists (e.g. dataset_c folder removed) falls back.
        if (list.length > 0 && !list.some((d) => d.id === getActiveDataset())) {
          const fallback = list.find((d) => d.id === DEFAULT_DATASET) || list.find((d) => d.id === 'baseline') || list[0];
          setDatasetId(fallback.id);
        }
      })
      .catch((err) => {
        if (!cancelled) setDatasetsError(err);
      })
      .finally(() => {
        if (!cancelled) setDatasetsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [setDatasetId]);

  return (
    <DatasetContext.Provider
      value={{ datasetId, datasets, datasetsLoading, datasetsError, setDatasetId }}
    >
      {children}
    </DatasetContext.Provider>
  );
}

export function useDataset() {
  return useContext(DatasetContext);
}
