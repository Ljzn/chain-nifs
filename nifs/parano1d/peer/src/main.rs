//! Profile, body retrieval and explicit direct relay. Peer responses are not trust anchors.
mod consensus;
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use libp2p::{
    noise, request_response as rr,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, StreamProtocol, SwarmBuilder,
};
use noid_chain::{block_header::block_id, consensus::NetworkConfig};
use noid_p2p::{
    header_sync_codec::HeaderSyncCodec,
    manifest_page_codec::ManifestPageCodec,
    mempool_sync_codec::MempoolSyncCodec,
    network_profile::{NetworkProfileCodec, NetworkProfileRequest, NetworkProfileResponse},
    object_codec::ObjectCodec,
    object_protocol::{DataResponseStatus, GetObjectsRequest, ObjectId},
    protocol::GetStateSegmentRequest,
    protocol::{
        decode_snapshot_manifest_page, GetSnapshotManifestPageRequest, GetStateManifestRequest,
        SnapshotManifestPageObjectId,
    },
    protocol::{GetHeadersRequest, MempoolRequest},
    state_manifest_codec::StateManifestCodec,
    state_segment_codec::StateSegmentCodec,
};
use parano1d_peer::NetworkProfile;
use serde_json::json;
use std::time::Duration;

#[derive(NetworkBehaviour)]
struct Reader {
    profile: rr::Behaviour<NetworkProfileCodec>,
    headers: rr::Behaviour<HeaderSyncCodec>,
    objects: rr::Behaviour<ObjectCodec>,
    relay: rr::Behaviour<MempoolSyncCodec>,
    manifest: rr::Behaviour<StateManifestCodec>,
    segment: rr::Behaviour<StateSegmentCodec>,
    page: rr::Behaviour<ManifestPageCodec>,
}

fn protocol<C: rr::Codec<Protocol = StreamProtocol> + Clone + Default + Send + 'static>(
    id: &str,
) -> Result<rr::Behaviour<C>> {
    Ok(rr::Behaviour::new(
        [(
            StreamProtocol::try_from_owned(id.to_owned())?,
            rr::ProtocolSupport::Full,
        )],
        rr::Config::default(),
    ))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args
        .next()
        .context("expected peer multiaddress or replay")?;
    if command == "replay" || command == "project" {
        let dir = args.next().context("archive path")?;
        let height = args.next().context("height")?.parse()?;
        let mut hash = [0; 32];
        hex::decode_to_slice(args.next().context("block hash")?, &mut hash)?;
        let body = parano1d_peer::archive::load(std::path::Path::new(&dir), height, &hash)?;
        if command == "project" {
            println!("{}", parano1d_peer::projection::project(body.block())?);
            return Ok(());
        }
        println!(
            "{}",
            json!({"height":height,"hash":hex::encode(hash),"tx_root":hex::encode(body.block().header.tx_root),"pages":body.block().transactions.len(),"canonical_verified":false})
        );
        return Ok(());
    }
    let relay = command == "relay";
    let state = command == "state";
    let consensus = command == "consensus";
    let addr = if relay || state || consensus {
        args.next().context("missing peer")?
    } else {
        command
    }
    .parse::<libp2p::Multiaddr>()?;
    let expected = args
        .next()
        .map(|s| {
            hex::decode(s)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("expected 32-byte bank digest"))
        })
        .transpose()?;
    let mut payment = if relay {
        ensure!(expected.is_some(), "expected profile required");
        use std::io::Read;
        let mut length = [0u8; 4];
        let mut input = std::io::stdin().lock();
        input.read_exact(&mut length)?;
        let size = u32::from_be_bytes(length) as usize;
        ensure!((1..=264735).contains(&size), "invalid payment length");
        let mut data = vec![0; size];
        input.read_exact(&mut data)?;
        Some(data)
    } else {
        None
    };
    let mut candidate = None;
    let mut sent = None;
    let height = args
        .next()
        .map(|s| s.parse::<u64>())
        .transpose()?
        .unwrap_or(0);
    let archive = if consensus {
        None
    } else {
        args.next().map(std::path::PathBuf::from)
    };
    let hash_arg = args.next();
    let bootstrap = consensus && hash_arg.as_deref() == Some("bootstrap");
    let required_hash = hash_arg
        .filter(|_| !bootstrap)
        .map(|s| {
            let mut hash = [0; 32];
            hex::decode_to_slice(s, &mut hash)?;
            Ok::<_, anyhow::Error>(hash)
        })
        .transpose()?;
    if consensus {
        ensure!(
            height >= 144 && (bootstrap || required_hash.is_some()) && expected.is_some(),
            "expected height and base hash"
        );
    }
    let mut generation = [0; 32];
    if let Some(digest) = args.next() {
        ensure!(
            state && required_hash.is_some(),
            "unexpected snapshot digest"
        );
        hex::decode_to_slice(digest, &mut generation)?;
    }
    let wanted = args
        .map(|arg| arg.parse::<u32>())
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(
        wanted.len() <= 64 && (wanted.is_empty() || (state && generation != [0; 32])),
        "expected a pinned input request"
    );
    let network = NetworkConfig::mainnet();
    let id = network.p2p_protocol_id;
    let reader = Reader {
        profile: protocol(&format!("{id}/sync/profile/6"))?,
        headers: protocol(&format!("{id}/sync/headers/5"))?,
        objects: protocol(&format!("{id}/sync/objects/2"))?,
        relay: protocol(&format!("{id}/sync/mempool/4"))?,
        manifest: protocol(&format!("{id}/sync/manifest/7"))?,
        segment: protocol(&format!("{id}/sync/segment/7"))?,
        page: protocol(&format!("{id}/sync/manifest-page/1"))?,
    };
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_dns()?
        .with_behaviour(|_| reader)?
        .build();
    swarm.dial(addr)?;
    let mut leased = None;
    let mut pending = None;
    let mut anchor_query = None;
    let mut requested_manifest = None;
    let mut pending_segments = std::collections::HashMap::new();
    let mut input_rows = Vec::new();
    let mut pages = std::collections::HashMap::new();
    let mut descriptors = Vec::new();
    let mut manifest = None;
    if state {
        ensure!(
            expected.is_some(),
            "state requires a pinned network profile"
        );
    }
    let profile = NetworkProfile::for_proof_bank(expected.unwrap_or([0; 32]));
    tokio::time::timeout(Duration::from_secs(20),async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished{peer_id,..}=>{
                    swarm.behaviour_mut().profile.send_request(&peer_id,NetworkProfileRequest{expected_profile_id:profile.profile_id});
                }
                SwarmEvent::OutgoingConnectionError {error,..}=>bail!("dial: {error}"),
                SwarmEvent::ConnectionClosed{..}=>bail!("connection closed"),
                SwarmEvent::Behaviour(ReaderEvent::Profile(rr::Event::Message{peer,message:rr::Message::Response{response,..},..}))=>{
                    let remote=response.profile;
                    ensure!(remote.is_for_proof_bank(remote.history_proof_bank_id),"inconsistent peer network profile");
                    if expected.is_none(){
                        println!("{}",json!({"peer":peer.to_string(),"untrusted_bank":hex::encode(remote.history_proof_bank_id),"network_version":remote.wire_version}));
                        return Ok(())
                    }
                    ensure!(remote==profile,"wrong profile");
                    if state {
                        let token=swarm.behaviour_mut().manifest.send_request(&peer,GetStateManifestRequest{requester_height:0,requested_manifest_digest:generation});
                        requested_manifest=Some((peer,token));
                        continue;
                    }
                    if let Some(intent_bytes)=payment.take(){
                        let token=swarm.behaviour_mut().relay.send_request(&peer,MempoolRequest::Push{intent_bytes,inbound_memory_permit:None});
                        sent=Some((peer,token));
                        continue;
                    }
                    let (start_height,count)=if consensus {(height-144,2048)}else{(height,2)};
                    let token=swarm.behaviour_mut().headers.send_request(&peer,GetHeadersRequest{start_height,count,include_inventory:true});
                    leased=Some((peer,token));
                }
                SwarmEvent::Behaviour(ReaderEvent::Profile(rr::Event::Message{message:rr::Message::Request{channel,request,..},..})) if expected.is_some() && request.expected_profile_id==profile.profile_id => {
                    let _=swarm.behaviour_mut().profile.send_response(channel,NetworkProfileResponse{profile});
                }
                SwarmEvent::Behaviour(ReaderEvent::Manifest(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    ensure!(requested_manifest.take()==Some((peer,request_id)),"unsolicited manifest");
                    ensure!(response.has_canonical_page_shape() && response.eff_log==16 && (24..=32).contains(&response.log_slots),"invalid manifest layout");
                    let snapshot=response.snapshot_id().context("invalid manifest identity")?;
                    ensure!(generation==[0;32] || response.manifest_digest==generation,"snapshot digest changed");
                    if let Some(pin)=required_hash {ensure!(snapshot.boundary.hash==pin && height==snapshot.boundary.height,"snapshot moved beyond pin");}
                    ensure!(!response.descriptor_pages.is_empty(),"empty manifest");
                    for page in &response.descriptor_pages {
                        let object=SnapshotManifestPageObjectId{snapshot,page:*page};
                        let token=swarm.behaviour_mut().page.send_request(&peer,GetSnapshotManifestPageRequest{object});
                        pages.insert(token,(peer,object));
                    }
                    manifest=Some(response);
                }
                SwarmEvent::Behaviour(ReaderEvent::Page(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    ensure!(pages.remove(&request_id)==Some((peer,response.object)) && response.status==DataResponseStatus::Ready,"bad page response");
                    descriptors.extend(decode_snapshot_manifest_page(response.object.page,response.data.as_deref().context("missing page")?).context("invalid page")?);
                    if pages.is_empty(){
                        let m=manifest.take().context("missing manifest")?;
                        descriptors.sort_unstable_by_key(|v|v.0);
                        ensure!(descriptors.len()==m.segment_count as usize,"incomplete snapshot");
                        let root=parano1d_peer::state::root(m.log_slots,&descriptors)?;
                        ensure!(root==m.state_root,"manifest state root mismatch");
                        let mut result=json!({"height":m.tip_height,"hash":hex::encode(m.tip_hash),"state_root":hex::encode(root),"active":m.active_slot_count,"segments":m.segment_count,"log_slots":m.log_slots,"manifest":hex::encode(m.manifest_digest),"canonical_verified":false});
                        if let (Some(pin),Some(dir))=(required_hash,&archive) {
                            let body=parano1d_peer::archive::load(dir,height,&pin)?;
                            let h=&body.block().header;
                            ensure!(h.state_root==root && h.log_slots==m.log_slots && h.active_slot_count==m.active_slot_count && h.alloc_counter==m.alloc_counter,"manifest does not match pinned block header");
                            if !wanted.is_empty(){
                                let ids:std::collections::BTreeSet<_>=wanted.iter().map(|s|(s>>16) as u16).collect();
                                for segment_id in ids {
                                    let (_,expected,len)=descriptors.iter().find(|d|d.0==segment_id).context("absent input segment")?;
                                    let request=GetStateSegmentRequest{segment_id,additional_segments:vec![],expected_tip_height:height,expected_tip_hash:pin,manifest_digest:generation};
                                    let token=swarm.behaviour_mut().segment.send_request(&peer,request);
                                    pending_segments.insert(token,(peer,segment_id,*expected,*len));
                                }
                                continue;
                            }
                            result["pinned"]=json!(true);
                            result["slots"]=json!(parano1d_peer::state::empty_slots(h.log_slots,&descriptors)?);
                            result["timestamp"]=json!(h.timestamp);
                            let fees:Vec<_>=(1..=noid_chain::consensus::BLOCK_MAX_LIVE_INPUTS as u64).map(|n| noid_chain::consensus::fees::fee_breakdown(n,2,h.active_slot_count,h.log_slots).required_total).collect();
                            result["fees"]=json!(fees);
                            let start=height-height%144;
                            let count=(height-start+1) as u16;
                            let token=swarm.behaviour_mut().headers.send_request(&peer,GetHeadersRequest{start_height:start,count,include_inventory:false});
                            anchor_query=Some((peer,token,result,pin,start));
                            continue;
                        }
                        println!("{result}");
                        return Ok(())
                    }
                }
                SwarmEvent::Behaviour(ReaderEvent::Segment(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    let (sender,id,digest,len)=pending_segments.remove(&request_id).context("unexpected segment")?;
                    ensure!(sender==peer && response.segment_id==id && response.status==DataResponseStatus::Ready && response.manifest_digest==generation && response.expected_tip_height==height && Some(response.expected_tip_hash)==required_hash && response.eff_log==16 && response.additional_segments.is_empty(),"unbound input segment");
                    let bytes=response.data.context("missing input segment")?;
                    ensure!(bytes.len()==len as usize,"wrong segment size");
                    input_rows.extend(parano1d_peer::state::inputs(height,id,digest,&bytes,&wanted)?);
                    if pending_segments.is_empty(){
                        ensure!(input_rows.len()==wanted.len(),"missing inputs");
                        println!("{}",json!({"inputs":input_rows,"manifest":hex::encode(generation)}));
                        return Ok(())
                    }
                }
                SwarmEvent::Behaviour(ReaderEvent::Segment(rr::Event::OutboundFailure{error,..}))|
                SwarmEvent::Behaviour(ReaderEvent::Manifest(rr::Event::OutboundFailure{error,..}))|SwarmEvent::Behaviour(ReaderEvent::Page(rr::Event::OutboundFailure{error,..}))=>bail!("state request: {error}"),
                SwarmEvent::Behaviour(ReaderEvent::Headers(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    if let Some((source,token,mut result,pin,start))=anchor_query.take(){
                        ensure!(source==peer && token==request_id && response.status==DataResponseStatus::Ready,"unexpected anchor response");
                        let records=response.records;
                        ensure!(records.len() as u64==height-start+1 && records[0].header.height==start,"missing epoch headers");
                        for pair in records.windows(2){ensure!(pair[0].header.height.checked_add(1)==Some(pair[1].header.height) && pair[1].header.prev_block_hash==block_id(&pair[0].header),"epoch header discontinuity");}
                        ensure!(block_id(&records.last().context("missing anchor")?.header)==pin,"wrong epoch branch");
                        result["epoch_anchor"]=json!(hex::encode(block_id(&records[0].header)));
                        println!("{result}");
                        return Ok(())
                    }
                    ensure!(leased==Some((peer,request_id)),"unrequested headers");
                    ensure!(response.status==DataResponseStatus::Ready,"peer busy");
                    if let Some(boundary)=response.snapshot_boundary.filter(|_|!consensus && required_hash.is_none()) {
                        println!("{}",json!({"unverified_snapshot_height":boundary.height}));
                    }
                    let records=response.records;
                    if consensus {
                        let tip=records.last().context("missing candidate headers")?;
                        let terminal=tip.terminal.context("missing tip terminal")?;
                        let headers:Vec<_>=records.iter().map(|r|r.header).collect();
                        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
                        let anchor=if bootstrap { block_id(headers.get(144).context("short bootstrap history")?) } else { required_hash.context("missing anchor")? };
                        let checked=consensus::check(&headers,height,anchor,now)?;
                        ensure!(terminal.claim.height==checked.tip.height && terminal.claim.semantic_header_id==noid_chain::block_header::semantic_header_id(&checked.tip),"terminal identity");
                        let id=ObjectId::Terminal(terminal);
                        let token=swarm.behaviour_mut().objects.send_request(&peer,GetObjectsRequest{objects:vec![id]});
                        pending=Some((peer,token,id,checked.tip));
                        candidate=Some(checked);
                        continue;
                    }
                    ensure!(!records.is_empty() && records.len()<=2 && records[0].header.height==height,"unexpected range");
                    for pair in records.windows(2){ensure!(pair[0].header.height.checked_add(1)==Some(pair[1].header.height) && pair[1].header.prev_block_hash==block_id(&pair[0].header),"header discontinuity");}
                    if required_hash.is_none(){for record in &records {println!("{}",json!({"height":record.header.height,"hash":hex::encode(block_id(&record.header)),"body":record.body.is_some(),"terminal":record.terminal.is_some(),"canonical_verified":false}));}}
                    let Some(body)=records[0].body else {ensure!(archive.is_none(),"peer has no body at requested height");return Ok(())};
                    let header=records[0].header;
                    if let Some(hash)=required_hash {ensure!(hash==block_id(&header),"wrong block at pinned height");}
                    ensure!(body.claim.height==height && body.claim.block_hash==block_id(&header),"body identity mismatch");
                    let id=ObjectId::BlockBody(body);
                    let token=swarm.behaviour_mut().objects.send_request(&peer,GetObjectsRequest{objects:vec![id]});
                    pending=Some((peer,token,id,header));
                }
                SwarmEvent::Behaviour(ReaderEvent::Objects(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    let (source,token,id,header)=pending.take().context("unsolicited object")?;
                    ensure!(source==peer && token==request_id && response.status==DataResponseStatus::Ready && response.objects.len()==1,"unexpected object response");
                    let payload=&response.objects[0];
                    let bytes=payload.bytes.as_deref().context("body unavailable")?;
                    ensure!(payload.object==id && id.matches_bytes(bytes),"body digest mismatch");
                    if let Some(checked)=candidate.take(){
                        println!("{}",checked.verify(bytes.to_vec())?);
                        return Ok(())
                    }
                    let decoded=noid_chain::block::payload::BlockBodyPayload::decode(bytes).map_err(|e|anyhow::anyhow!("body decode: {e:?}"))?;
                    let block=decoded.block();
                    ensure!(block.header==header,"header mismatch");
                    let root=noid_chain::block::native_assets::try_compute_tx_root_at(&block.transactions,height).map_err(|e|anyhow::anyhow!("invalid pages: {e:?}"))?;
                    ensure!(root==header.tx_root,"transaction root mismatch");
                    if let Some(dir)=&archive { parano1d_peer::archive::save(dir,height,&block_id(&header),bytes)?; }
                    if required_hash.is_some(){println!("{}",parano1d_peer::projection::project(block)?); return Ok(())}
                    println!("{}",json!({"height":header.height,"pages":block.transactions.len(),"tx_root":hex::encode(root),"canonical_verified":false}));
                    return Ok(())
                }
                SwarmEvent::Behaviour(ReaderEvent::Relay(rr::Event::Message{peer,message:rr::Message::Response{response,request_id},..}))=>{
                    ensure!(sent==Some((peer,request_id)) && response.txs.is_empty(),"unexpected relay response");
                    println!("{}",json!({"relay":"received","accepted":null}));
                    return Ok(())
                }
                SwarmEvent::Behaviour(ReaderEvent::Relay(rr::Event::OutboundFailure{error,..}))|
                SwarmEvent::Behaviour(ReaderEvent::Objects(rr::Event::OutboundFailure{error,..}))|
                SwarmEvent::Behaviour(ReaderEvent::Profile(rr::Event::OutboundFailure{error,..}))|SwarmEvent::Behaviour(ReaderEvent::Headers(rr::Event::OutboundFailure{error,..}))=>bail!("peer request: {error}"),
                _=>{}
            }
        }
    }).await?
}
