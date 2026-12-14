import { Suspense } from 'react';
import { Outlet } from 'react-router-dom';
import ToolBar from '../elements/toolBar/toolbar';
import SearchBar from '../elements/searchBar/searchbar';
import FullPageLoader from '../elements/FullPageLoader/FullPageLoader';

export default function AppLayout() {
  return (
    <ToolBar>
      <SearchBar />
      <main id="main-content" style={{ flex: 1, minHeight: 0, width: '100%' }}>
        <Suspense fallback={<FullPageLoader />}>
          <Outlet />
        </Suspense>
      </main>
    </ToolBar>
  );
}
