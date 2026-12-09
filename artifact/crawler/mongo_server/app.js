const express = require('express');
const bodyParser = require('body-parser');
const db = require('./db');
const findingsRoute = require('./findings');

// Findings bridge: the crawler POSTs each finding here and it is stored in MongoDB.
const port_string = process.env.PORT || "3000";
const port = parseInt(port_string);

let connections = [];

const app = express();
const http = require('http').createServer(app);
const io = require('socket.io')(http);
app.set("socketio", io);

//Use BodyParser to fill req.body
app.use(bodyParser.json({
  limit: "100mb"
}));
//and to support URL-encoded bodies
app.use(bodyParser.urlencoded({
  limit: '100mb',  extended: true, parameterLimit: 50000
}));

app.use('/', findingsRoute);



db.initDb((err, db) => {
  if (err) {
    console.log(err);
  } else {
    io.on("connection", function(socket){
      console.log("a user connected");
      socket.on("disconnect", function(){
        console.log("user disconnected");
      });
    });

    http.listen(port, function () {
      console.log("---------------------------------------------------------------");
      console.log("Findings bridge running at http://127.0.0.1:" + port);
      console.log("---------------------------------------------------------------");
    });

  }
});
