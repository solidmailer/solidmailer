"""Independent folder uploads through real TLS, cross-checked with JMAP."""
import base64
import http.client
import json
import struct
import uuid

from mapi_fx_clients import decode
from mapi_hierarchy import contains


def run(port,fixture,tls,Client,path,connect,logon):
    auth="Basic "+base64.b64encode((fixture["email"]+":"+fixture["password"]).encode()).decode()
    replica=uuid.UUID(fixture["owner"]).bytes_le
    client_guid=uuid.uuid4().bytes_le

    def jmap(method,args):
        body=json.dumps({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[[method,{"accountId":fixture["owner"],**args},"r"]]}).encode()
        connection=http.client.HTTPSConnection("127.0.0.1",port,context=tls,timeout=30)
        connection.request("POST","/jmap",body,{"Authorization":auth,"Content-Type":"application/json"})
        response=connection.getresponse();data=json.loads(response.read());connection.close()
        assert response.status==200
        result=data["methodResponses"][0];assert result[0]==method,result
        return result[1]

    client=Client(path)
    assert client.call("Connect",connect)[0]==0
    live=set()

    def operation(body,handles,code=0):
        error,returned,output=client.rops(body,handles)
        assert error==0 and struct.unpack_from("<I",returned,2)[0]==code,(body[:8].hex(),error,returned[:32].hex(),hex(code))
        return returned,output

    def release(handle):
        assert client.rops(b"\1\0\0",[handle])[:2]==(0,b"")
        live.remove(handle)

    returned,handles=operation(logon,[0xffffffff]);store=handles[0];live.add(store)
    defaults=struct.unpack_from("<13Q",returned,7)

    def open_folder(fid):
        _,handles=operation(b"\2\0\0\1"+struct.pack("<Q",fid)+b"\0",[store,0xffffffff])
        live.add(handles[1]);return handles[1]

    root=open_folder(defaults[3])
    _,handles=operation(b"\x7e\0\0\1\0",[root,0xffffffff]);collector=handles[1];live.add(collector)
    returned,_=operation(b"\x7f\0\0"+struct.pack("<I",8),[store])
    assert returned[6:22]==replica
    first=int.from_bytes(returned[22:],"big")

    def key(number):return client_guid+number.to_bytes(8,"big")
    def source(number):return replica+(first+number).to_bytes(6,"big")
    def fid(source):return int.from_bytes(b"\1\0"+source[16:],"little")
    def binary(tag,value):return struct.pack("<IH",tag,len(value))+value

    def upload(source_key,name,change,history,modified,parent=b"",extra=None,code=0):
        values=binary(0x65e10102,parent)+binary(0x65e00102,source_key)+struct.pack("<IQ",0x30080040,modified)
        values+=binary(0x65e20102,change)+binary(0x65e30102,history)+struct.pack("<I",0x3001001f)+(name+"\0").encode("utf-16le")
        if extra is None:extra=[(0x3001001f,"This duplicate must be ignored")]
        properties=b""
        for tag,value in extra:
            properties+=struct.pack("<I",tag)
            properties+=(value+"\0").encode("utf-16le") if tag&0xffff==0x1f else bytes([value])
        returned,_=operation(b"\x73\0\0"+struct.pack("<H",6)+values+struct.pack("<H",len(extra))+properties,[collector],code)
        if not code:assert returned[6:]==b"\0"*8,"hierarchy import returned an FID instead of required zero"

    def props(handle,tags):
        response,_=operation(b"\7\0\0"+struct.pack("<HHH",0,1,len(tags))+struct.pack("<"+"I"*len(tags),*tags),[handle])
        assert response[6]==0,(tags,response[6:32].hex())
        values,offset=[],7
        for tag in tags:
            kind=tag&0xffff
            if kind==0x102:
                size=struct.unpack_from("<H",response,offset)[0];offset+=2
                values.append(response[offset:offset+size]);offset+=size
            elif kind in (3,0x14,0x40,0xb):
                size={3:4,0x14:8,0x40:8,0xb:1}[kind]
                values.append(int.from_bytes(response[offset:offset+size],"little"));offset+=size
            else:
                assert kind==0x1f
                start=offset
                while response[offset:offset+2]!=b"\0\0":
                    assert offset+2<=len(response);offset+=2
                values.append(response[start:offset].decode("utf-16le"));offset+=2
        assert offset==len(response)
        return values

    def download(handle):
        wire=b"";cuts=[]
        for _ in range(1000):
            returned,_=operation(b"\x4e\0\0"+struct.pack("<H",65000),[handle])
            status,_,_,_,size=struct.unpack_from("<HHHBH",returned,6)
            wire+=returned[15:];assert size==len(returned)-15
            if size:cuts.append(len(wire))
            if status==3:return decode(wire,cuts,synchronization=True)
        raise AssertionError("folder transfer did not finish")

    def checkpoint(snapshot=False):
        _,handles=operation(b"\x82\0\0\1",[collector,0xffffffff]);handle=handles[1];live.add(handle)
        if snapshot:return handle
        tokens=download(handle);release(handle)
        assert tokens[0]==(0x403a0003,None) and tokens[-1]==(0x403b0003,None)
        return dict(tokens[1:-1])

    initial=checkpoint()
    frozen=checkpoint(snapshot=True)
    ticks=133700000000000003
    upload(source(0),"Invalid empty properties",key(1),b"",ticks,extra=[],code=0x80070057)
    # A rejected request has not begun a valid import and must not freeze the
    # client's initial state stream.
    operation(b"\x75\0\0"+struct.pack("<II",0x67960102,0),[collector])
    operation(b"\x77\0\0",[collector])
    upload(source(0),"Imported Parent",key(1),b"",ticks,extra=[(0x3004001f,"Preserved native comment"),(0x10f4000b,True)])
    parent=open_folder(fid(source(0)))
    tags=[0x65e20102,0x65e30102,0x30080040,0x67a40014,0x3001001f,0x3004001f,0x10f4000b]
    current=props(parent,tags)
    assert current[0]==key(1) and current[2]==ticks and current[4:]==["Imported Parent","Preserved native comment",1],current
    state=checkpoint();assert set(state)=={0x67960102}
    old=download(frozen);release(frozen)
    assert dict(old[1:-1])==initial,"later uploads changed an earlier checkpoint snapshot"
    cn=int.from_bytes(current[3].to_bytes(8,"little")[2:],"big")
    assert contains(state[0x67960102],replica,cn),"committed hierarchy upload did not acknowledge Seen"
    assert initial!=state
    before=jmap("Mailbox/get",{})
    parent_mailbox=next(item for item in before["list"] if item["name"]=="Imported Parent")
    # Delivery changes counts, not the folder's own hierarchy version. If it
    # changes the CK, a concurrent offline rename becomes a false conflict.
    connection=http.client.HTTPSConnection("127.0.0.1",port,context=tls,timeout=30)
    connection.request("POST","/jmap/upload/"+fixture["owner"],b"From: admin@example.test\r\nSubject: Count-only mail\r\n\r\nCounted body.\r\n",{"Authorization":auth,"Content-Type":"message/rfc822"})
    response=connection.getresponse();blob=json.loads(response.read());connection.close()
    assert response.status==201
    imported=jmap("Email/import",{"emails":{"count":{"blobId":blob["blobId"],"mailboxIds":{parent_mailbox["id"]:True}}}})
    assert "count" in imported["created"]
    count_change=props(parent,tags[:4]+[0x36020003])
    assert count_change[:4]==current[:4] and count_change[4]==1,("mail delivery changed the folder version",current[:4],count_change)
    before=jmap("Mailbox/get",{})
    upload(source(0),"Ignored duplicate",key(1),b"",ticks,code=0x80040801)
    assert jmap("Mailbox/get",{})["state"]==before["state"] and checkpoint()==state

    upload(source(1),"Child",key(2),b"",ticks+10,parent=source(0))
    assert props(parent,[0x65e20102])[0]!=key(1),"a real child-folder creation did not change the parent's hierarchy version"
    upload(source(2),"Other Parent",key(3),b"",ticks+20)
    parent_history=props(parent,[0x65e30102])[0]
    upload(source(0),"Moved Parent",key(4),parent_history,ticks+30,parent=source(2))
    mailboxes=jmap("Mailbox/get",{})["list"]
    moved=next(item for item in mailboxes if item["name"]=="Moved Parent")
    other=next(item for item in mailboxes if item["name"]=="Other Parent")
    child=next(item for item in mailboxes if item["name"]=="Child")
    assert moved["id"]==parent_mailbox["id"] and moved["parentId"]==other["id"] and child["parentId"]==moved["id"]
    child_handle=open_folder(fid(source(1)))
    assert props(child_handle,[0x65e10102])[0]==source(0),"subtree move changed the client's parent FID"
    assert props(child_handle,[0x65e20102,0x30080040])==[key(2),ticks+10],"an ancestor move changed an untouched child's own version"
    prior=checkpoint();upload(source(0),"Cycle",key(5),props(parent,[0x65e30102])[0],ticks+40,parent=source(1),code=0x80070057)
    assert checkpoint()==prior

    # A bad parent must not consume the new offline FID or make a partial folder.
    before=jmap("Mailbox/get",{})
    upload(source(3),"Rejected parent",key(6),b"",ticks,parent=source(7),code=0x80040800)
    assert jmap("Mailbox/get",{})["state"]==before["state"] and checkpoint()==prior
    upload(source(3),"Free after rejection",key(6),b"",ticks)
    upload(replica+(first+100).to_bytes(6,"big"),"Unallocated",key(7),b"",ticks,code=0x80040800)

    # Direct edits create native history but preserve foreign predecessors.
    renamed=jmap("Mailbox/set",{"update":{moved["id"]:{"name":"Server Folder"}}})
    assert moved["id"] in renamed["updated"]
    server_key,server_history,server_time=props(parent,[0x65e20102,0x65e30102,0x30080040])
    assert server_key[:16]==replica and key(4) in server_history and server_time%10==0
    prior=checkpoint()
    upload(source(0),"Equal time must lose",key(8),b"",server_time)
    unchanged=props(parent,[0x3001001f,0x65e20102,0x65e30102,0x30080040])
    assert unchanged[0]=="Server Folder" and unchanged[1]==server_key and unchanged[3]==server_time
    assert key(8) in unchanged[2] and server_key in unchanged[2]
    assert checkpoint()==prior,"conflict resolution acknowledged a result the client has not seen"
    newer=server_time+100000003
    upload(source(0),"Newer incoming folder",key(9),b"",newer,extra=[(0x3004001f,"Incoming winner")])
    won=props(parent,[0x3001001f,0x65e20102,0x65e30102,0x30080040,0x3004001f])
    assert won[0:2]==["Newer incoming folder",key(9)] and won[3:]==[newer,"Incoming winner"]
    assert key(9) in won[2] and server_key in won[2] and checkpoint()==prior

    # The independent hierarchy decoder must see the same provenance as
    # direct native property reads, including NoForeignIdentifiers downloads.
    configure=b"\x70\0\0\1"+struct.pack("<BBHHIH",2,9,0x101,0,1,0)
    _,handles=operation(configure,[root,0xffffffff]);transfer=handles[1];live.add(transfer)
    tokens=download(transfer);release(transfer)
    records=[];record=None
    for tag,value in tokens:
        if tag==0x40120003:
            record={};records.append(record)
        elif record is not None and tag in (0x3001001f,0x65e00102,0x65e20102,0x65e30102,0x30080040,0x65e10102):
            record[tag]=value
    downloaded=next(record for record in records if record.get(0x3001001f)=="Newer incoming folder")
    assert downloaded[0x65e00102]==source(0) and downloaded[0x65e20102]==key(9)
    assert downloaded[0x30080040]==newer and downloaded[0x65e30102]==won[2]

    # Metadata-only INBOX imports keep the default folder identity and assign
    # a new CN even though its mandatory name and parent remain unchanged.
    inbox=open_folder(defaults[4])
    inbox_key,inbox_history,inbox_time,inbox_cn,inbox_name=props(inbox,tags[:5])
    inbox_source=replica+defaults[4].to_bytes(8,"little")[2:]
    upload(inbox_source,inbox_name,key(11),inbox_history,inbox_time+3,extra=[(0x3004001f,"INBOX native comment")])
    changed_inbox=props(inbox,tags[:5]+[0x3004001f])
    assert changed_inbox[0]==key(11) and changed_inbox[2]==inbox_time+3 and changed_inbox[3]!=inbox_cn
    assert changed_inbox[4:]==[inbox_name,"INBOX native comment"]

    # A removed object never makes its claimed client FID available again.
    disposable=next(item for item in jmap("Mailbox/get",{})["list"] if item["name"]=="Free after rejection")
    removed=jmap("Mailbox/set",{"destroy":[disposable["id"]]});assert disposable["id"] in removed["destroyed"]
    upload(source(3),"Cannot resurrect",key(10),b"",newer+1,code=0x80040800)
    for handle in list(live):release(handle)
    assert client.call("Disconnect",b"\0"*4)[0]==0
    print("Independent native folder uploads preserve IDs, imported history, exact times, duplicates and atomic subtree moves.")
