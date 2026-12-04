// Host test for the portable ESP32 FSM.  Build & run:
//   g++ -std=c++17 -Wall -Wextra -Werror -O2 test_fsm.cpp -o /tmp/bfw_test_fsm
//   /tmp/bfw_test_fsm
#include <array>
#include <cstdint>
#include <iostream>

#include "bfw_fsm.hpp"

using bfw::Config;
using bfw::Event;
using bfw::Fsm;
using bfw::State;

static int failures = 0;
#define CHECK(cond)                                                        \
  do {                                                                     \
    if (!(cond)) {                                                         \
      std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " << #cond \
                << "\n";                                                   \
      ++failures;                                                          \
    }                                                                      \
  } while (0)

static Config default_cfg() { return Config{}; }

static Fsm make_fsm(State want, const Config& cfg = default_cfg()) {
  Fsm f(cfg);
  if (want == State::Safe) return f;
  // Drive through the legitimate paths; no test-only state injection.
  f.arm_confirm("OP-A", 0);
  f.arm_confirm("OP-B", 100);
  if (want == State::Armed) return f;
  f.fire(100, "test fire");
  return f;
}

struct Expect { bool allowed; State to; };

// Independent expectation matrix (states x events).
static const Expect kExpected[3][7] = {
    // SAFE:     arm   fire   hb     disarm kill   deadman fault
    {{false, State::Safe}, {false, State::Safe}, {false, State::Safe},
     {false, State::Safe}, {true, State::Safe}, {false, State::Safe},
     {true, State::Safe}},
    // ARMED:
    {{false, State::Armed}, {true, State::Fired}, {true, State::Armed},
     {true, State::Safe}, {true, State::Safe}, {true, State::Safe},
     {true, State::Safe}},
    // FIRED: everything denied, state unchanged
    {{false, State::Fired}, {false, State::Fired}, {false, State::Fired},
     {false, State::Fired}, {false, State::Fired}, {false, State::Fired},
     {false, State::Fired}},
};

static const State kStates[3] = {State::Safe, State::Armed, State::Fired};
static const Event kEvents[7] = {
    Event::ArmConfirm, Event::Fire, Event::Heartbeat, Event::Disarm,
    Event::Kill, Event::DeadmanExpired, Event::Fault};

static void test_full_transition_table() {
  for (int si = 0; si < 3; ++si) {
    for (int ei = 0; ei < 7; ++ei) {
      Fsm f = make_fsm(kStates[si]);
      bfw::Result r = f.handle(kEvents[ei], "OP-X", 100);
      CHECK(r.from == kStates[si]);
      CHECK(r.allowed == kExpected[si][ei].allowed);
      CHECK(f.state() == kExpected[si][ei].to);
    }
  }
}

static void test_dual_confirm() {
  Fsm f(default_cfg());
  CHECK(!f.arm_confirm("OP-A", 0).allowed);
  CHECK(!f.arm_confirm("OP-A", 100).allowed);  // duplicate
  CHECK(f.state() == State::Safe);
  CHECK(f.arm_confirm("OP-B", 200).allowed);
  CHECK(f.state() == State::Armed);
}

static void test_confirm_window() {
  Config c = default_cfg();
  Fsm f(c);
  CHECK(!f.arm_confirm("OP-A", 1000).allowed);
  CHECK(!f.arm_confirm("OP-B", 6001).allowed);  // 5001 ms later
  CHECK(f.state() == State::Safe);
  CHECK(f.arm_confirm("OP-C", 6002).allowed);   // new quorum of two
}

static void test_confirm_window_boundary() {
  Fsm f(default_cfg());
  CHECK(!f.arm_confirm("OP-A", 0).allowed);
  CHECK(f.arm_confirm("OP-B", 5000).allowed);  // exactly at window edge
}

static void test_interlock_blocks_arm() {
  Fsm f(default_cfg());
  f.set_interlock(false, "battery 5%");
  CHECK(!f.arm_confirm("OP-A", 0).allowed);
  CHECK(!f.arm_confirm("OP-B", 1).allowed);
  CHECK(f.state() == State::Safe);
}

static void test_deadman_boundary() {
  Fsm f = make_fsm(State::Armed);  // armed at t=100, last_hb=100
  CHECK(!f.tick(100 + 9999).allowed);  // not yet
  CHECK(f.state() == State::Armed);
  bfw::Result r = f.tick(100 + 10000);
  CHECK(r.allowed);
  CHECK(f.state() == State::Safe);
  CHECK(r.reason.find("rollback") != std::string::npos);
}

static void test_heartbeat_refresh() {
  Fsm f = make_fsm(State::Armed);
  for (uint32_t t = 1000; t <= 9000; t += 1000) {
    CHECK(f.heartbeat(t).allowed);
  }
  CHECK(!f.tick(18999).allowed);
  CHECK(f.tick(19000).allowed);
  CHECK(f.state() == State::Safe);
}

static void test_auto_fire() {
  Config c = default_cfg();
  c.auto_fire = true;
  c.allow_auto_fire = true;
  CHECK(c.validate());
  Fsm f = make_fsm(State::Armed, c);
  bfw::Result r = f.tick(10100);
  CHECK(r.allowed);
  CHECK(f.state() == State::Fired);
  CHECK(f.fired_reason().find("deadman auto-fire") != std::string::npos);
}

static void test_auto_fire_requires_opt_in() {
  Config c = default_cfg();
  c.auto_fire = true;
  c.allow_auto_fire = false;
  CHECK(!c.validate());
  CHECK(!Fsm(c).valid());
}

static void test_kill_and_terminal() {
  Fsm f = make_fsm(State::Armed);
  CHECK(f.kill(200, "range kill").allowed);
  CHECK(f.state() == State::Safe);
  CHECK(f.kill_latched());
  CHECK(!f.arm_confirm("OP-A", 300).allowed);
  CHECK(!f.fire(300, "x").allowed);

  Fsm g = make_fsm(State::Fired);
  CHECK(!g.kill(200, "too late").allowed);
  CHECK(!g.provisioning_reset().allowed);  // FIRED is terminal
}

static void test_fault_rollback() {
  Fsm f = make_fsm(State::Armed);
  CHECK(f.fault(200, "battery_low").allowed);
  CHECK(f.state() == State::Safe);
  CHECK(f.fault_latched());
  CHECK(f.fault_reason() == "battery_low");
}

static void test_provisioning_reset() {
  Fsm f = make_fsm(State::Safe);
  f.kill(0, "test");
  CHECK(!f.arm_confirm("OP-A", 1).allowed);
  CHECK(f.provisioning_reset().allowed);
  CHECK(!f.kill_latched());
  CHECK(!f.arm_confirm("OP-A", 2).allowed);  // still needs quorum
  CHECK(f.arm_confirm("OP-B", 3).allowed);
}

int main() {
  test_full_transition_table();
  test_dual_confirm();
  test_confirm_window();
  test_confirm_window_boundary();
  test_interlock_blocks_arm();
  test_deadman_boundary();
  test_heartbeat_refresh();
  test_auto_fire();
  test_auto_fire_requires_opt_in();
  test_kill_and_terminal();
  test_fault_rollback();
  test_provisioning_reset();

  if (failures == 0) {
    std::cout << "C++ FSM: all tests passed (12 groups, 21-cell matrix)\n";
    return 0;
  }
  std::cerr << failures << " check(s) failed\n";
  return 1;
}
