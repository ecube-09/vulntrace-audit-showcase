import {createRoot} from "react-dom/client";
import {useRecord, type Snapshot} from "./shared";
import Comparison from "./comparisons/Comparison";
import Graph from "./graph/Graph";
import {Requirements,Verification} from "./assurance/Registers";
import Repositories from "./repositories/Repositories";
import {Overview,History,Search,Pending} from "./activity/Activity";

function App(){
  const snapshots=useRecord<Snapshot[]>("/api/workspace/snapshots");
  if(location.pathname==="/search") return <Search/>;
  if(!snapshots.data) return <Pending {...snapshots} label="snapshot register"/>;
  const pages={"/overview":Overview,"/repositories":Repositories,"/comparisons":Comparison,"/graph":Graph,
    "/requirements":Requirements,"/verification":Verification,"/history":History};
  const Screen=pages[location.pathname as keyof typeof pages];
  return Screen ? <Screen snapshots={snapshots.data}/> : <a href="/">Open workspace</a>;
}

createRoot(document.getElementById("application")!).render(<App/>);
