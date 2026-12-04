// Portable ESP32 arming state machine (no Arduino / mbedtls dependency).
// This is the deployment-side twin of bomb_fw/state_machine.py; both are kept
// in lockstep by tests/test_fsm.cpp and tests/test_state_machine.py.
//
// SAFE -> ARMED requires N distinct operator confirmations inside a bounded
// window plus green interlocks.  ARMED -> FIRED is the only firing path.
// FIRED is terminal.  Kill latches SAFE and needs physical provisioning reset.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

namespace bfw {

enum class State : uint8_t { Safe, Armed, Fired };
enum class Event : uint8_t {
  ArmConfirm, Fire, Heartbeat, Disarm, Kill, DeadmanExpired, Fault
};

inline const char* to_string(State s) {
  switch (s) {
    case State::Safe: return "SAFE";
    case State::Armed: return "ARMED";
    case State::Fired: return "FIRED";
  }
  return "?";
}
inline const char* to_string(Event e) {
  switch (e) {
    case Event::ArmConfirm: return "arm_confirm";
    case Event::Fire: return "fire";
    case Event::Heartbeat: return "heartbeat";
    case Event::Disarm: return "disarm";
    case Event::Kill: return "kill";
    case Event::DeadmanExpired: return "deadman_expired";
    case Event::Fault: return "fault";
  }
  return "?";
}

struct Config {
  uint8_t confirmers_required = 2;
  uint32_t confirm_window_ms = 5000;
  uint32_t heartbeat_timeout_ms = 10000;
  bool auto_fire = false;         // dead-man policy
  bool allow_auto_fire = false;   // independent provisioning opt-in
  bool validate() const {
    return confirmers_required >= 2 && confirmers_required <= kMaxOperators &&
           confirm_window_ms > 0 && heartbeat_timeout_ms > 0 &&
           !(auto_fire && !allow_auto_fire);
  }
  static constexpr uint8_t kMaxOperators = 8;
};

struct Result {
  bool allowed = false;
  State from = State::Safe;
  State to = State::Safe;
  Event event = Event::Fault;
  std::string reason;
};

class Fsm {
 public:
  explicit Fsm(const Config& cfg) : cfg_(cfg), valid_(cfg.validate()) {}
  bool valid() const { return valid_; }

  State state() const { return state_; }
  bool kill_latched() const { return kill_latched_; }
  bool fault_latched() const { return fault_latched_; }
  const std::string& fault_reason() const { return fault_reason_; }
  uint32_t armed_at() const { return armed_at_; }
  uint32_t last_heartbeat() const { return last_hb_; }
  const std::string& fired_reason() const { return fired_reason_; }

  void set_interlock(bool ok, const char* why = "") {
    interlock_ok_ = ok;
    interlock_reason_ = ok ? "" : why;
  }

  Result handle(Event ev, const char* op, uint32_t now_ms) {
    switch (ev) {
      case Event::ArmConfirm: return arm_confirm(op, now_ms);
      case Event::Fire:       return fire(now_ms, "explicit fire command");
      case Event::Heartbeat:  return heartbeat(now_ms);
      case Event::Disarm:     return disarm(now_ms, "operator disarm");
      case Event::Kill:       return kill(now_ms, "authenticated kill");
      case Event::DeadmanExpired: return deadman(now_ms);
      case Event::Fault:      return fault(now_ms, op ? op : "fault");
    }
    return deny(Event::Fault, now_ms, "unknown event");
  }

  Result arm_confirm(const char* op, uint32_t now_ms) {
    if (state_ != State::Safe) return deny(Event::ArmConfirm, now_ms, "not SAFE");
    if (kill_latched_) return deny(Event::ArmConfirm, now_ms, "kill latched");
    if (fault_latched_) return deny(Event::ArmConfirm, now_ms, "fault latched: " + fault_reason_);
    if (!interlock_ok_) return deny(Event::ArmConfirm, now_ms, "interlock: " + interlock_reason_);
    if (op == nullptr || op[0] == '\0') return deny(Event::ArmConfirm, now_ms, "empty operator");

    // Expire confirmations older than the window, measured from `now`.
    prune(now_ms);
    for (uint8_t i = 0; i < count_; ++i) {
      if (std::strncmp(ids_[i].data(), op, ids_[i].size() - 1) == 0) {
        return deny(Event::ArmConfirm, now_ms, "duplicate operator");
      }
    }
    if (count_ >= Config::kMaxOperators) {
      return deny(Event::ArmConfirm, now_ms, "confirm table full");
    }
    std::strncpy(ids_[count_].data(), op, ids_[0].size() - 1);
    ids_[count_][ids_[0].size() - 1] = '\0';
    at_[count_] = now_ms;
    ++count_;
    if (count_ < cfg_.confirmers_required) {
      return deny(Event::ArmConfirm, now_ms,
                  "quorum " + std::to_string(count_) + "/" +
                  std::to_string(cfg_.confirmers_required));
    }
    count_ = 0;
    armed_at_ = now_ms;
    last_hb_ = now_ms;
    return allow(Event::ArmConfirm, State::Armed, now_ms, "dual confirm quorum");
  }

  Result heartbeat(uint32_t now_ms) {
    if (state_ != State::Armed) return deny(Event::Heartbeat, now_ms, "state != ARMED");
    last_hb_ = now_ms;
    return allow(Event::Heartbeat, State::Armed, now_ms, "heartbeat refreshed");
  }

  Result fire(uint32_t now_ms, const char* why) {
    if (state_ != State::Armed) return deny(Event::Fire, now_ms, "not ARMED");
    if (kill_latched_) return deny(Event::Fire, now_ms, "kill latched");
    if (fault_latched_) return deny(Event::Fire, now_ms, "fault latched");
    fired_at_ = now_ms;
    fired_reason_ = why ? why : "fire";
    last_hb_ = 0;
    return allow(Event::Fire, State::Fired, now_ms, fired_reason_);
  }

  Result disarm(uint32_t now_ms, const char* why) {
    if (state_ != State::Armed) return deny(Event::Disarm, now_ms, "state != ARMED");
    armed_at_ = 0;
    last_hb_ = 0;
    count_ = 0;
    return allow(Event::Disarm, State::Safe, now_ms, why ? why : "disarm");
  }

  Result kill(uint32_t now_ms, const char* why) {
    if (state_ == State::Fired) return deny(Event::Kill, now_ms, "already FIRED (terminal)");
    kill_latched_ = true;
    count_ = 0;
    last_hb_ = 0;
    armed_at_ = 0;
    return allow(Event::Kill, State::Safe, now_ms, why ? why : "kill");
  }

  Result fault(uint32_t now_ms, const char* why) {
    if (state_ == State::Fired) return deny(Event::Fault, now_ms, "already FIRED (terminal)");
    fault_latched_ = true;
    fault_reason_ = why ? why : "fault";
    count_ = 0;
    if (state_ == State::Armed) {
      last_hb_ = 0;
      armed_at_ = 0;
      return allow(Event::Fault, State::Safe, now_ms, "fault: " + fault_reason_ + " -> rollback");
    }
    return allow(Event::Fault, State::Safe, now_ms, "fault latched: " + fault_reason_);
  }

  Result tick(uint32_t now_ms) {
    if (state_ == State::Armed && elapsed(now_ms, last_hb_) >= cfg_.heartbeat_timeout_ms) {
      return deadman(now_ms);
    }
    return Result{false, state_, state_, Event::DeadmanExpired, "timer inactive"};
  }

  // Physical maintenance action only; never reachable over the radio.
  Result provisioning_reset() {
    if (state_ == State::Fired) {
      return Result{false, state_, state_, Event::Fault, "FIRED is terminal"};
    }
    kill_latched_ = false;
    fault_latched_ = false;
    fault_reason_.clear();
    count_ = 0;
    state_ = State::Safe;
    last_hb_ = 0;
    armed_at_ = 0;
    return Result{true, State::Safe, State::Safe, Event::Fault, "provisioning reset"};
  }

  Result deadman(uint32_t now_ms) {
    if (state_ != State::Armed) {
      return deny(Event::DeadmanExpired, now_ms, "state != ARMED");
    }
    if (cfg_.auto_fire && cfg_.allow_auto_fire) {
      fired_at_ = now_ms;
      fired_reason_ = "deadman auto-fire (provisioned)";
      last_hb_ = 0;
      return allow(Event::DeadmanExpired, State::Fired, now_ms, fired_reason_);
    }
    last_hb_ = 0;
    armed_at_ = 0;
    return allow(Event::DeadmanExpired, State::Safe, now_ms, "deadman expiry -> safe rollback");
  }

 private:
  static uint32_t elapsed(uint32_t now, uint32_t then) { return now - then; }

  Result allow(Event ev, State to, uint32_t /*now*/, const std::string& why) {
    Result r{true, state_, to, ev, why};
    state_ = to;
    return r;
  }
  Result deny(Event ev, uint32_t /*now*/, const std::string& why) {
    return Result{false, state_, state_, ev, why};
  }

  void prune(uint32_t now_ms) {
    uint8_t w = 0;
    for (uint8_t i = 0; i < count_; ++i) {
      if (elapsed(now_ms, at_[i]) <= cfg_.confirm_window_ms) {
        if (w != i) {
          std::memcpy(ids_[w].data(), ids_[i].data(), ids_[0].size());
          at_[w] = at_[i];
        }
        ++w;
      }
    }
    count_ = w;
  }

  Config cfg_;
  bool valid_;
  State state_ = State::Safe;
  bool kill_latched_ = false;
  bool fault_latched_ = false;
  std::string fault_reason_;
  bool interlock_ok_ = true;
  std::string interlock_reason_;
  uint32_t armed_at_ = 0;
  uint32_t last_hb_ = 0;
  uint32_t fired_at_ = 0;
  std::string fired_reason_;
  uint8_t count_ = 0;
  std::array<std::array<char, 17>, Config::kMaxOperators> ids_{};
  std::array<uint32_t, Config::kMaxOperators> at_{};
};

}  // namespace bfw
